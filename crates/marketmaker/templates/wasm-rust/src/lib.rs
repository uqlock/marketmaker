//! The plugin's logic, written against the plugin ABI directly: the module exports
//! its memory, `nl_alloc`, `nl_start` and `nl_handle`, and imports `nl_log` (and, to
//! make requests, `nl_send`) from the module `nl`. Messages are JSON; see the
//! browser's host API documentation for `Start`, `Delivery` and the requests.
//!
//! Built with `devkit build`, which runs
//! `cargo build --release --target wasm32-unknown-unknown` and copies the module into
//! the package directory under the name the manifest gives it.

use std::cell::RefCell;

#[link(wasm_import_module = "nl")]
unsafe extern "C" {
    fn nl_log(level: i32, ptr: *const u8, len: usize);
}

/// `nl_log` levels: 0 debug, 1 info, 2 warning, 3 error.
const INFO: i32 = 1;

thread_local! {
    /// The buffers the host asked for during the current call, freed when it ends.
    static INPUTS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn log(text: &str) {
    // SAFETY: the host copies `text.len()` bytes from `text.as_ptr()`, which lie in this
    // module's memory for the whole call, and keeps no pointer after it returns.
    unsafe { nl_log(INFO, text.as_ptr(), text.len()) }
}

/// The message the host wrote at `ptr`: a buffer this module handed out in `nl_alloc`.
fn input(ptr: *const u8, len: usize) -> Vec<u8> {
    INPUTS.with(|inputs| {
        inputs
            .borrow()
            .iter()
            .find(|buffer| buffer.as_ptr() == ptr && buffer.len() == len)
            .cloned()
            .unwrap_or_default()
    })
}

/// Frees every buffer handed out during the call.
fn done() {
    INPUTS.with(|inputs| inputs.borrow_mut().clear());
}

/// A buffer of `len` bytes for a message from the host.
#[unsafe(no_mangle)]
pub extern "C" fn nl_alloc(len: usize) -> *mut u8 {
    let mut buffer = vec![0; len];
    let ptr = buffer.as_mut_ptr();
    // Moving the vector keeps its heap buffer, so `ptr` stays valid until `done`.
    INPUTS.with(|inputs| inputs.borrow_mut().push(buffer));
    ptr
}

/// Called once after the module is loaded, with the JSON `Start`.
#[unsafe(no_mangle)]
pub extern "C" fn nl_start(ptr: *const u8, len: usize) -> i32 {
    let start = input(ptr, len);
    log(&format!("started with {} bytes of start data", start.len()));
    done();
    0
}

/// Called for each delivery (an event, a reply, a widget action) with its JSON, and
/// the bytes it announces, if any.
#[unsafe(no_mangle)]
pub extern "C" fn nl_handle(ptr: *const u8, len: usize, data: *const u8, data_len: usize) -> i32 {
    let delivery = input(ptr, len);
    let attached = input(data, data_len);
    let text = String::from_utf8_lossy(&delivery);
    let shown: String = text.chars().take(200).collect();
    log(&format!(
        "delivery {shown} with {} attached bytes",
        attached.len()
    ));
    done();
    0
}
