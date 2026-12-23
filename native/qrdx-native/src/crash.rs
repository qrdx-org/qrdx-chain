//! A fatal signal's native side, for the node's crash log (qrdx/node/run_record.py).
//!
//! Python's faulthandler writes the crash log: the signal and every Python thread's stack. A
//! signal on a thread that runs no Python — this module's (the store's flusher and MDBX's
//! writer, the transport's workers, the pool's) or a C library's — it reports as no thread at
//! all, and the reason an abort gives (an assertion's text, glibc finding the heap damaged, a
//! Rust panic) goes to stderr alone, where the container's log rotates it away. The public
//! testnet's node aborted on such a thread after two hours (2026-12-23) and its crash log could
//! say no more than that.
//!
//! ``crash_reporter(fd)`` puts a handler in front of faulthandler's for the fatal signals. Before
//! faulthandler's report it writes to the crash log: the struck thread's name and id; for an
//! abort, glibc's message (a failed assertion's — MDBX's panics are assertions — or the heap
//! check's); the last Rust panic; and the thread's native stack. Then it hands the signal on.
//!
//! In the handler, only what a signal handler may do: system calls, memory set aside beforehand
//! (no allocation — glibc's heap check aborts holding the heap's lock), glibc's backtrace (its
//! unwinder loaded beforehand). A watchdog ends the process should the report hang. Linux with
//! glibc only; elsewhere ``crash_reporter`` does nothing and says so.

use pyo3::prelude::*;

/// Write the native report of a fatal signal to ``fd`` (the crash log faulthandler writes to),
/// ahead of faulthandler's own. Call it after ``faulthandler.enable``; again to change ``fd``.
/// False where it cannot (not Linux with glibc).
#[pyfunction]
pub fn crash_reporter(fd: i32) -> bool {
    imp::install(fd)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod imp {
    use std::ffi::{c_int, c_void};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering::SeqCst};
    use std::sync::{Mutex, Once, OnceLock, TryLockError};

    const SIGNALS: [c_int; 5] = [
        libc::SIGSEGV,
        libc::SIGFPE,
        libc::SIGABRT,
        libc::SIGBUS,
        libc::SIGILL,
    ];
    const FRAMES: usize = 64;
    const WATCHDOG_SECONDS: u32 = 10;
    const PANIC_TEXT: usize = 600;

    static FD: AtomicI32 = AtomicI32::new(-1);
    static ENTERED: AtomicBool = AtomicBool::new(false);
    static DYING: AtomicI32 = AtomicI32::new(libc::SIGABRT);
    // glibc's ``__abort_msg``: where it keeps the message of an abort it causes
    static ABORT_MSG: AtomicUsize = AtomicUsize::new(0);
    // the handlers this one hands signals on to (faulthandler's), and their flags
    static PREVIOUS: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];
    static PREVIOUS_FLAGS: [AtomicI32; 5] = [const { AtomicI32::new(0) }; 5];
    // the name every thread nobody named inherits: the process's
    static PROCESS_NAME: OnceLock<[u8; 16]> = OnceLock::new();
    static PANIC: Mutex<String> = Mutex::new(String::new());
    static PANICS: AtomicU64 = AtomicU64::new(0);
    static PANIC_AT_MS: AtomicU64 = AtomicU64::new(0);
    static ONCE: Once = Once::new();

    /// glibc's (2.36) record of an abort's message: the mapping's size, then the text.
    #[repr(C)]
    struct AbortMsg {
        size: u32,
        msg: [u8; 0],
    }

    extern "C" {
        fn backtrace(buffer: *mut *mut c_void, size: c_int) -> c_int;
        fn backtrace_symbols_fd(buffer: *const *mut c_void, size: c_int, fd: c_int);
    }

    type Action = extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void);
    type Plain = extern "C" fn(c_int);

    pub fn install(fd: i32) -> bool {
        FD.store(fd, SeqCst);
        ONCE.call_once(|| unsafe {
            ABORT_MSG.store(
                libc::dlsym(libc::RTLD_DEFAULT, c"__abort_msg".as_ptr()) as usize,
                SeqCst,
            );
            // (the first backtrace loads glibc's unwinder, which allocates: here, not in a handler)
            let mut frames = [null_mut::<c_void>(); 4];
            backtrace(frames.as_mut_ptr(), frames.len() as c_int);
            let _ = PROCESS_NAME.set(process_name());
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                remember(info);
                previous(info);
            }));
        });
        let ours = handler as Action as usize;
        for (i, &sig) in SIGNALS.iter().enumerate() {
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, null(), &mut old) != 0 {
                    continue;
                }
                if old.sa_sigaction != ours {
                    PREVIOUS[i].store(old.sa_sigaction, SeqCst);
                    PREVIOUS_FLAGS[i].store(old.sa_flags, SeqCst);
                }
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = ours;
                // (SA_NODEFER: a fault in the report reaches faulthandler; SA_ONSTACK: the
                // alternate stack faulthandler sets up, where there is one)
                action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_NODEFER;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(sig, &action, null_mut());
            }
        }
        true
    }

    /// A Rust panic, kept for the report of a signal that may follow it (a panic while
    /// panicking, or unwinding out of a function that cannot, aborts). Panic-free itself: a
    /// panic here would abort.
    fn remember(info: &std::panic::PanicHookInfo<'_>) {
        let (name, n) = thread_name();
        let thread = String::from_utf8_lossy(&name[..n]).into_owned();
        let payload = info.payload();
        let what = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("(a value that is not text)");
        let at = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_default();
        let mut text = format!("thread '{thread}' panicked at {at}: {what}").replace('\n', " ");
        if text.len() > PANIC_TEXT {
            let mut end = PANIC_TEXT;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        match PANIC.lock() {
            Ok(mut slot) => *slot = text,
            Err(poisoned) => *poisoned.into_inner() = text,
        }
        PANIC_AT_MS.store(now_ms(), SeqCst);
        PANICS.fetch_add(1, SeqCst);
    }

    extern "C" fn handler(sig: c_int, info: *mut libc::siginfo_t, ctx: *mut c_void) {
        unsafe {
            let errno = *libc::__errno_location();
            if !ENTERED.swap(true, SeqCst) {
                let fd = FD.load(SeqCst);
                if fd >= 0 {
                    watchdog(sig);
                    report(Out(fd), sig, ctx);
                }
            }
            *libc::__errno_location() = errno;
            pass_on(sig, info, ctx);
            if sig == libc::SIGABRT {
                // (faulthandler ended the process — unless it is a container's first process:
                // the kernel ignores a signal's default action there, so glibc's abort would go
                // on to fault on purpose, and faulthandler report it all again as a segfault)
                libc::_exit(128 + sig);
            }
        }
    }

    /// Hand ``sig`` on to the handler before this one; with none, the default action.
    unsafe fn pass_on(sig: c_int, info: *mut libc::siginfo_t, ctx: *mut c_void) {
        let Some(i) = SIGNALS.iter().position(|&s| s == sig) else {
            return;
        };
        let previous = PREVIOUS[i].load(SeqCst);
        if previous == libc::SIG_DFL || previous == libc::SIG_IGN {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(sig, &action, null_mut());
            libc::raise(sig);
            return;
        }
        if PREVIOUS_FLAGS[i].load(SeqCst) & libc::SA_SIGINFO != 0 {
            let f: Action = std::mem::transmute(previous);
            f(sig, info, ctx);
        } else {
            let f: Plain = std::mem::transmute(previous);
            f(sig);
        }
    }

    extern "C" fn watchdog_fired(_: c_int) {
        unsafe { libc::_exit(128 + DYING.load(SeqCst)) }
    }

    /// End the process in WATCHDOG_SECONDS whatever the report does (a lock another thread
    /// died holding): a node that hangs is not restarted.
    unsafe fn watchdog(sig: c_int) {
        DYING.store(sig, SeqCst);
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = watchdog_fired as Plain as usize;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGALRM, &action, null_mut());
        libc::alarm(WATCHDOG_SECONDS);
    }

    unsafe fn report(out: Out, sig: c_int, ctx: *mut c_void) {
        let tid = libc::syscall(libc::SYS_gettid) as u64;
        let pid = libc::getpid() as u64;
        let (name, n) = thread_name();
        out.text("Native report: ");
        out.text(signal_name(sig));
        out.text(" on thread '");
        out.bytes(&name[..n]);
        out.text("' (");
        if tid == pid {
            out.text("the main thread; ");
        } else if PROCESS_NAME.get().is_some_and(|p| *p == name) {
            out.text("unnamed; ");
        }
        out.text("thread id ");
        out.num(tid);
        out.text(" of process ");
        out.num(pid);
        out.text(")\n");
        if sig == libc::SIGABRT {
            abort_message(&out);
        }
        last_panic(&out);
        stack(&out, ctx);
        out.text("\n");
    }

    unsafe fn abort_message(out: &Out) {
        let slot = ABORT_MSG.load(SeqCst) as *const *const AbortMsg;
        if slot.is_null() {
            return;
        }
        let msg = std::ptr::read_volatile(slot);
        if msg.is_null() {
            return;
        }
        let room = ((*msg).size as usize)
            .saturating_sub(std::mem::size_of::<u32>())
            .min(8192);
        let text = (*msg).msg.as_ptr();
        let mut len = 0;
        while len < room && *text.add(len) != 0 {
            len += 1;
        }
        out.text("Abort message: ");
        out.line(std::slice::from_raw_parts(text, len));
        out.text("\n");
    }

    fn last_panic(out: &Out) {
        let count = PANICS.load(SeqCst);
        if count == 0 {
            return;
        }
        let text = match PANIC.try_lock() {
            Ok(text) => text,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            // (this thread aborted recording one)
            Err(TryLockError::WouldBlock) => {
                out.text("Last Rust panic: (being recorded)\n");
                return;
            }
        };
        let ago = now_ms().saturating_sub(PANIC_AT_MS.load(SeqCst));
        out.text("Last Rust panic (");
        out.num(ago / 1000);
        out.text(".");
        out.num(ago % 1000 / 100);
        out.text(" s before; ");
        out.num(count);
        out.text(" this run): ");
        out.line(text.as_bytes());
        out.text("\n");
    }

    unsafe fn stack(out: &Out, ctx: *mut c_void) {
        let mut frames = [null_mut::<c_void>(); FRAMES];
        let n = backtrace(frames.as_mut_ptr(), FRAMES as c_int).max(0) as usize;
        // (from the instruction the signal interrupted: the frames before it are the handler's)
        let pc = interrupted(ctx);
        let start = frames[..n]
            .iter()
            .position(|&f| pc != 0 && f as usize == pc)
            .unwrap_or(0);
        out.text("Native stack, innermost first:\n");
        for frame in &frames[start..n] {
            out.text("  ");
            backtrace_symbols_fd(frame, 1, out.0);
        }
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn interrupted(ctx: *mut c_void) -> usize {
        if ctx.is_null() {
            return 0;
        }
        (*(ctx as *const libc::ucontext_t)).uc_mcontext.gregs[libc::REG_RIP as usize] as usize
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn interrupted(ctx: *mut c_void) -> usize {
        if ctx.is_null() {
            return 0;
        }
        (*(ctx as *const libc::ucontext_t)).uc_mcontext.pc as usize
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn interrupted(_: *mut c_void) -> usize {
        0
    }

    fn signal_name(sig: c_int) -> &'static str {
        match sig {
            libc::SIGABRT => "SIGABRT",
            libc::SIGSEGV => "SIGSEGV",
            libc::SIGBUS => "SIGBUS",
            libc::SIGILL => "SIGILL",
            libc::SIGFPE => "SIGFPE",
            _ => "signal",
        }
    }

    /// The calling thread's name (the kernel's: 15 bytes at most), and its length.
    fn thread_name() -> ([u8; 16], usize) {
        let mut name = [0u8; 16];
        unsafe { libc::prctl(libc::PR_GET_NAME, name.as_mut_ptr()) };
        let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        (name, n)
    }

    /// The process's name, which a thread nobody named keeps (/proc/self/comm, as the main
    /// thread's own may have been renamed).
    fn process_name() -> [u8; 16] {
        let mut name = [0u8; 16];
        if let Ok(text) = std::fs::read("/proc/self/comm") {
            let text = text.strip_suffix(b"\n").unwrap_or(&text);
            let n = text.len().min(15);
            name[..n].copy_from_slice(&text[..n]);
        }
        name
    }

    fn now_ms() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
    }

    /// Writes straight to a file descriptor: no buffer, no allocation.
    struct Out(c_int);

    impl Out {
        fn bytes(&self, mut b: &[u8]) {
            while !b.is_empty() {
                let n = unsafe { libc::write(self.0, b.as_ptr().cast(), b.len()) };
                if n > 0 {
                    b = &b[n as usize..];
                } else if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                    continue;
                } else {
                    return;
                }
            }
        }

        fn text(&self, s: &str) {
            self.bytes(s.as_bytes())
        }

        fn num(&self, mut v: u64) {
            let mut digits = [0u8; 20];
            let mut i = digits.len();
            loop {
                i -= 1;
                digits[i] = b'0' + (v % 10) as u8;
                v /= 10;
                if v == 0 {
                    break;
                }
            }
            self.bytes(&digits[i..])
        }

        /// ``b`` as one line: its line breaks as spaces, its trailing ones dropped.
        fn line(&self, b: &[u8]) {
            let mut end = b.len();
            while end > 0 && matches!(b[end - 1], b'\n' | b'\r' | b' ' | b'\t') {
                end -= 1;
            }
            for (i, part) in b[..end].split(|&c| c == b'\n').enumerate() {
                if i > 0 {
                    self.bytes(b" ");
                }
                self.bytes(part);
            }
        }
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod imp {
    pub fn install(_fd: i32) -> bool {
        false
    }
}
