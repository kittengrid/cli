use super::{Action, handshake, probe, terminal};
use nix::{
    pty::{OpenptyResult, openpty},
    sys::{
        signal::{Signal, raise},
        termios::{LocalFlags, tcgetattr},
    },
};
use rustix::{
    fs::{OFlags, fcntl_setfl},
    io::{Errno, dup, read, write},
    termios::{Winsize, tcsetwinsize},
};
use std::{os::fd::OwnedFd, time::Duration};
use tokio::time::{sleep, timeout};

fn size(cols: u16, rows: u16) -> Winsize {
    Winsize {
        ws_col: cols,
        ws_row: rows,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

pub(super) fn fixture() -> (Action<'static>, OpenptyResult) {
    let pair = openpty(None, None).unwrap();
    fcntl_setfl(&pair.master, OFlags::NONBLOCK).unwrap();
    fcntl_setfl(&pair.slave, OFlags::NONBLOCK).unwrap();
    tcsetwinsize(&pair.slave, size(92, 31)).unwrap();
    let tty = terminal::Terminal::new(dup(&pair.slave).unwrap()).unwrap();
    (Action::Shell(tty), pair)
}

async fn expect(master: &OwnedFd, expected: &[u8]) {
    let mut buffer = vec![0; expected.len()];
    let mut offset = 0;
    while offset < buffer.len() {
        match read(master, &mut buffer[offset..]) {
            Ok(0) => panic!("terminal closed"),
            Ok(n) => offset += n,
            Err(Errno::AGAIN) => sleep(Duration::from_millis(1)).await,
            Err(err) => panic!("terminal read failed: {err}"),
        }
    }
    assert_eq!(buffer, expected);
}

#[tokio::test]
async fn forwards_control_bytes_and_resize_and_restores_terminal_on_exit_or_disconnect() {
    for normal_exit in [true, false] {
        let (action, pair) = fixture();
        let original = tcgetattr(&pair.slave).unwrap();
        let interact = async {
            // No newline: the prompt must be visible immediately.
            expect(&pair.master, b"$ ").await;
            let raw = tcgetattr(&pair.slave).unwrap();
            assert!(
                !raw.local_flags
                    .intersects(LocalFlags::ICANON | LocalFlags::ISIG | LocalFlags::ECHO)
            );
            write(&pair.master, b"\x03").unwrap();
            expect(&pair.master, b"^C").await;
            tcsetwinsize(&pair.master, size(120, 45)).unwrap();
            raise(Signal::SIGWINCH).unwrap();
            expect(&pair.master, b"resized").await;
            write(&pair.master, if normal_exit { b"\x04" } else { b"!" }).unwrap();
        };
        let (result, ()) = timeout(Duration::from_secs(6), async {
            tokio::join!(probe(true, true, action), interact)
        })
        .await
        .unwrap();
        assert_eq!(tcgetattr(&pair.slave).unwrap(), original);
        if normal_exit {
            assert_eq!(result.unwrap(), 17);
        } else {
            assert!(matches!(
                result,
                Err(handshake::Error::Terminal(terminal::Error::Closed))
            ));
        }
    }
}
