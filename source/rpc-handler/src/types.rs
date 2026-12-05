/// Updates for the console logger in main.rs (it replaced the terminal UI).
#[derive(Debug)]
pub enum UiUpdate {
    /// A peer finished its handshake: the number of peers now connected.
    PeerUpdate(usize),
    /// A transaction was written; the logger only uses this to notice the channel closing.
    NewTx,
    Shutdown,
}
