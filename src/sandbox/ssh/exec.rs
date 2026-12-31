use russh::{Channel, ChannelMsg, client::Msg};
use std::time::Duration;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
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
    #[error("Failed to write command output: {0}")]
    Output(#[from] std::io::Error),
}

pub(super) struct Command<'a> {
    pub argv: &'a [String],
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
    pub async fn run(self, mut channel: Channel<Msg>) -> Result<u8, Error> {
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
        channel.eof().await.map_err(|_| Error::Request)?;
        let mut status = None;
        // Exit status and EOF need not arrive together. Drain until channel close.
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } => self.stdout.write_all(&data).await?,
                ChannelMsg::ExtendedData { data, ext: 1 } => self.stderr.write_all(&data).await?,
                ChannelMsg::ExitStatus { exit_status } => {
                    status = Some(u8::try_from(exit_status).unwrap_or(255))
                }
                ChannelMsg::ExitSignal { .. } => return Err(Error::Signal),
                ChannelMsg::Close => break,
                _ => (),
            }
        }
        self.stdout.flush().await?;
        self.stderr.flush().await?;
        status.ok_or(Error::MissingStatus)
    }
}
