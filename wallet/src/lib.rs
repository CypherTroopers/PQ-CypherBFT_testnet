//! Browser bindings for the same leanSPHINCS release used by the node.
//! A dedicated Web Worker instantiates fresh WASM memory per wallet action.
use lean_sphincs::{Message, SecretKey, LeanSphincsExpandedSecretKey, SIG_SIZE, PUB_KEY_SIZE};

#[repr(C)]
struct WalletBuffer {
    seed: SecretKey,
    message: Message,
    public: [u8; PUB_KEY_SIZE],
    signature: [u8; SIG_SIZE],
}

#[unsafe(no_mangle)]
pub extern "C" fn allocate() -> *mut u8 {
    Box::into_raw(Box::new(WalletBuffer {
        seed: [0; 32],
        message: [0; 40],
        public: [0; PUB_KEY_SIZE],
        signature: [0; SIG_SIZE],
    })).cast()
}

/// # Safety
/// Caller owns one live allocation from allocate(), with the seed and message initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn run(ptr: *mut u8, sign: bool) -> bool {
    let buf = unsafe { &mut *ptr.cast::<WalletBuffer>() };
    let key = LeanSphincsExpandedSecretKey::new(&buf.seed);
    let pk = key.public_key();
    buf.public = pk.to_bytes();
    if sign {
        let sig = key.sign(&buf.message);
        if !lean_sphincs::verify(&pk, &buf.message, &sig) {
            return false;
        }
        buf.signature = sig.to_bytes();
    }
    true
}

/// # Safety
/// Caller transfers its only live allocation from allocate(), exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn release(ptr: *mut u8) {
    drop(unsafe { Box::from_raw(ptr.cast::<WalletBuffer>()) });
}
