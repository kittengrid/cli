use super::Timings;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client::Msg};
use rustix::{
    fs::{Mode, OFlags, open},
    termios::{self, OptionalActions, Termios},
};
use std::{
    env,
    io::{self, IsTerminal},
    os::fd::OwnedFd,
    time::Duration,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal::unix::{Signal, SignalKind, signal},
    time::timeout,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "Interactive SSH requires a terminal on stdin and stdout; use `sandbox exec` for pipes"
    )]
    NotTerminal,
    #[error("Local terminal error: {0}")]
    Local(#[from] io::Error),
    #[error("SSH server rejected the PTY request")]
    Pty,
    #[error("SSH server rejected the shell request")]
    Shell,
    #[error("SSH shell setup timed out")]
    Timeout,
    #[error("SSH terminal channel failed")]
    Channel(#[from] russh::Error),
    #[error("SSH shell closed without an exit status")]
    Closed,
    #[error("SSH shell interrupted")]
    Interrupted,
}

pub(super) struct Terminal(AsyncFd<OwnedFd>);

struct RawMode<'a> {
    fd: &'a OwnedFd,
    saved: Termios,
}

impl<'a> RawMode<'a> {
    fn enter(fd: &'a OwnedFd) -> io::Result<Self> {
        let saved = termios::tcgetattr(fd)?;
        let mut raw = saved.clone();
        raw.make_raw();
        termios::tcsetattr(fd, OptionalActions::Now, &raw)?;
        Ok(Self { fd, saved })
    }
}

impl Drop for RawMode<'_> {
    fn drop(&mut self) {
        if let Err(err) = termios::tcsetattr(self.fd, OptionalActions::Now, &self.saved) {
            log::warn!("Failed to restore terminal settings: {err}");
        }
    }
}

impl Terminal {
    pub fn open() -> Result<Self, Error> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(Error::NotTerminal);
        }
        // A separate open file description keeps O_NONBLOCK off the parent's
        // stdin/stdout. AsyncFd also leaves no background reader after exit.
        let fd = open(
            "/dev/tty",
            OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        Self::new(fd)
    }

    pub(super) fn new(fd: OwnedFd) -> Result<Self, Error> {
        // SAFETY: AsyncFd exclusively owns this OwnedFd. Its descriptor is
        // stable and cannot be replaced or closed before deregistration.
        let tty = unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?;
        Ok(Self(tty))
    }

    fn size(&self) -> io::Result<(u32, u32)> {
        let size = termios::tcgetwinsize(self.0.get_ref())?;
        Ok((
            if size.ws_col == 0 {
                80
            } else {
                size.ws_col.into()
            },
            if size.ws_row == 0 {
                24
            } else {
                size.ws_row.into()
            },
        ))
    }

    pub async fn run(self, mut channel: Channel<Msg>, mut timings: Timings) -> Result<u8, Error> {
        let resize = signal(SignalKind::window_change())?;
        let (cols, rows) = self.size()?;
        let term = env::var("TERM")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "xterm-256color".into());
        timeout(Duration::from_secs(12), async {
            channel
                .request_pty(true, &term, cols, rows, 0, 0, &[])
                .await?;
            if !matches!(channel.wait().await, Some(ChannelMsg::Success)) {
                return Err(Error::Pty);
            }
            timings.mark("PTY allocated");
            channel.request_shell(true).await?;
            if !matches!(channel.wait().await, Some(ChannelMsg::Success)) {
                return Err(Error::Shell);
            }
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout)??;

        timings.mark("shell request accepted");
        let mut term = signal(SignalKind::terminate())?;
        let mut hup = signal(SignalKind::hangup())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut quit = signal(SignalKind::quit())?;
        let _raw = RawMode::enter(self.0.get_ref())?;
        let (reader, writer) = channel.split();
        // In raw mode keyboard Ctrl-C is a byte sent to the guest. External
        // termination signals instead unwind the guard and restore the TTY.
        tokio::select! {
            result = self.output(reader, timings) => result,
            result = self.input(writer, resize) => result,
            _ = term.recv() => Err(Error::Interrupted),
            _ = hup.recv() => Err(Error::Interrupted),
            _ = interrupt.recv() => Err(Error::Interrupted),
            _ = quit.recv() => Err(Error::Interrupted),
        }
    }

    async fn input(&self, channel: ChannelWriteHalf<Msg>, mut resize: Signal) -> Result<u8, Error> {
        let mut buf = [0; 8192];
        loop {
            tokio::select! {
                n = self.0.async_io(Interest::READABLE, |fd| rustix::io::read(fd, &mut buf[..]).map_err(Into::into)) => {
                    let n = n?;
                    if n == 0 { return Err(Error::Closed); }
                    channel.data_bytes(buf[..n].to_vec()).await?;
                }
                Some(()) = resize.recv() => {
                    let (cols, rows) = self.size()?;
                    channel.window_change(cols, rows, 0, 0).await?;
                }
            }
        }
    }

    async fn output(&self, mut channel: ChannelReadHalf, timings: Timings) -> Result<u8, Error> {
        let mut first_output = Some(timings);
        let mut status = None;
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, ext: 1 } => {
                    if !data.is_empty()
                        && let Some(mut timings) = first_output.take()
                    {
                        timings.mark("first shell output");
                    }
                    let mut remaining = &data[..];
                    while !remaining.is_empty() {
                        let n = self
                            .0
                            .async_io(Interest::WRITABLE, |fd| {
                                rustix::io::write(fd, remaining).map_err(Into::into)
                            })
                            .await?;
                        if n == 0 {
                            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                        }
                        remaining = &remaining[n..];
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    status = Some(u8::try_from(exit_status).unwrap_or(255))
                }
                ChannelMsg::ExitSignal { .. } => return Err(Error::Interrupted),
                ChannelMsg::Close => break,
                _ => (),
            }
        }
        status.ok_or(Error::Closed)
    }
}
