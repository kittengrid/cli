use super::Timings;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client::Msg};
use std::{
    io::{self, Read},
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    time::timeout,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SSH server rejected the command")]
    Rejected,
    #[error("SSH command request failed")]
    Request,
    #[error("SSH command request timed out; the command may have started")]
    Timeout,
    #[error("SSH command ended without a confirmed exit status")]
    MissingStatus,
    #[error("SSH command terminated by a signal")]
    Signal,
    #[error("Failed to read command input: {0}")]
    Input(io::Error),
    #[error("Failed to forward command input")]
    Forward,
    #[error("Failed to write command output: {0}")]
    Output(#[from] std::io::Error),
}

pub(super) struct Command<'a> {
    pub argv: &'a [String],
    pub stdin: Box<dyn Read + Send>,
    pub stdout: &'a mut (dyn AsyncWrite + Unpin),
    pub stderr: &'a mut (dyn AsyncWrite + Unpin),
}

// Microsandbox passes a single SSH exec string to the guest shell with -c.
// Quote every argument, including empty strings and the executable itself.
fn shell_command(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| format!("'{}'", arg.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

impl Command<'_> {
    pub async fn run(self, mut channel: Channel<Msg>, mut timings: Timings) -> Result<u8, Error> {
        timeout(Duration::from_secs(12), async {
            channel
                .exec(true, shell_command(self.argv))
                .await
                .map_err(|_| Error::Request)?;
            match channel.wait().await {
                Some(ChannelMsg::Success) => Ok(()),
                Some(ChannelMsg::Failure) => Err(Error::Rejected),
                _ => Err(Error::Request),
            }
        })
        .await
        .map_err(|_| Error::Timeout)??;
        timings.mark("exec request accepted");
        let (reader, writer) = channel.split();
        let output = receive(reader, self.stdout, self.stderr);
        tokio::pin!(output);
        tokio::select! {
            biased;
            // A remote process can exit without reading all (or any) input.
            result = &mut output => result,
            sent = send_input(self.stdin, writer) => {
                sent?;
                output.await
            }
        }
    }
}

async fn send_input(
    mut input: Box<dyn Read + Send>,
    channel: ChannelWriteHalf<Msg>,
) -> Result<(), Error> {
    // Tokio stdin can hold runtime shutdown open on a blocked read. This CLI
    // runs one command per process: a dedicated reader can be left behind on
    // early remote exit without waiting for the local pipe or terminal to close.
    let (tx, mut rx) = mpsc::channel(1);
    thread::Builder::new()
        .name("exec-stdin".into())
        .spawn(move || {
            let mut buf = [0; 16 * 1024];
            while !tx.is_closed() {
                let chunk = match input.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => Ok(buf[..n].to_vec()),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        let _ = tx.blocking_send(Err(err));
                        break;
                    }
                };
                if tx.blocking_send(chunk).is_err() {
                    break;
                }
            }
        })
        .map_err(Error::Input)?;
    while let Some(chunk) = rx.recv().await {
        channel
            .data_bytes(chunk.map_err(Error::Input)?)
            .await
            .map_err(|_| Error::Forward)?;
    }
    channel.eof().await.map_err(|_| Error::Forward)
}

async fn receive(
    mut channel: ChannelReadHalf,
    stdout: &mut (dyn AsyncWrite + Unpin),
    stderr: &mut (dyn AsyncWrite + Unpin),
) -> Result<u8, Error> {
    let mut status = None;
    // Exit status and EOF need not arrive together. Drain until channel close.
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => stdout.write_all(&data).await?,
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.write_all(&data).await?,
            ChannelMsg::ExitStatus { exit_status } => {
                status = Some(u8::try_from(exit_status).unwrap_or(255))
            }
            ChannelMsg::ExitSignal { .. } => return Err(Error::Signal),
            ChannelMsg::Close => break,
            _ => (),
        }
    }
    stdout.flush().await?;
    stderr.flush().await?;
    status.ok_or(Error::MissingStatus)
}
