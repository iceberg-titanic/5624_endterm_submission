// TUNABLE PARAMETERS
/// How often the owner process is checked.
const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

// `--owner-pid`: the process that started the crawler (the Iceberg app). When it is gone, however it ended, the
// crawler shuts down as on Ctrl-C (saving the peer book and the layers journal), so it never outlives the app and
// keeps sending requests after the app's Tor client has exited. Without the option nothing is watched.

/// Completes when the owner process has exited; never when there is no owner or it cannot be watched.
pub async fn gone(pid: Option<u32>) {
    let Some(pid) = pid else { return std::future::pending().await };
    let Some(owner) = Owner::open(pid) else {
        tracing::warn!(pid, "The owner process cannot be watched; the crawler will not stop with it");
        return std::future::pending().await;
    };
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        if !owner.alive() {
            return;
        }
    }
}

/// Unix: the owner is this process's parent, and a process whose parent exits is given another parent.
#[cfg(unix)]
struct Owner(u32);

#[cfg(unix)]
impl Owner {
    fn open(pid: u32) -> Option<Self> {
        (std::os::unix::process::parent_id() == pid).then_some(Self(pid))
    }

    fn alive(&self) -> bool {
        std::os::unix::process::parent_id() == self.0
    }
}

/// Windows: a handle opened once, so a new process that later gets the same pid is not mistaken for the owner.
#[cfg(windows)]
struct Owner(usize);

#[cfg(windows)]
mod win {
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const WAIT_TIMEOUT: u32 = 258;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        pub fn WaitForSingleObject(handle: *mut core::ffi::c_void, millis: u32) -> u32;
        pub fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
}

#[cfg(windows)]
impl Owner {
    fn open(pid: u32) -> Option<Self> {
        // SAFETY: a plain kernel32 call; a null handle (no such process, or no access) is handled.
        let handle = unsafe { win::OpenProcess(win::SYNCHRONIZE, 0, pid) };
        (!handle.is_null()).then_some(Self(handle as usize))
    }

    /// A process handle is signalled once the process has exited; a zero wait only reads that state.
    fn alive(&self) -> bool {
        // SAFETY: the handle was opened by `open` and is closed only in `drop`.
        unsafe { win::WaitForSingleObject(self.0 as *mut _, 0) == win::WAIT_TIMEOUT }
    }
}

#[cfg(windows)]
impl Drop for Owner {
    fn drop(&mut self) {
        // SAFETY: closes the handle `open` returned, once.
        unsafe { win::CloseHandle(self.0 as *mut _) };
    }
}

#[cfg(not(any(unix, windows)))]
struct Owner;

#[cfg(not(any(unix, windows)))]
impl Owner {
    fn open(_pid: u32) -> Option<Self> {
        None
    }

    fn alive(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_owner_is_never_gone() {
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), gone(None)).await.is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_running_process_is_alive_and_an_exited_one_is_not() {
        let own = Owner::open(std::process::id()).expect("this process");
        assert!(own.alive());
        let mut child = std::process::Command::new("cmd").args(["/C", "exit"]).spawn().expect("a short child");
        let watched = Owner::open(child.id()).expect("the child");
        child.wait().unwrap();
        assert!(!watched.alive());
    }

    #[cfg(unix)]
    #[test]
    fn only_the_parent_can_be_the_owner() {
        assert!(Owner::open(std::os::unix::process::parent_id()).is_some_and(|o| o.alive()));
        assert!(Owner::open(std::process::id()).is_none());
    }
}
