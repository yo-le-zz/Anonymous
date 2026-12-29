//! Clé symétrique de 32 octets dans sa propre page mémoire, verrouillée
//! (pas d'écriture en swap) et effacée à la libération.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::ptr::NonNull;

use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
// Une page par clé : déverrouiller une clé ne déverrouille jamais sa voisine.
// 16 Kio couvre les noyaux à grandes pages (Raspberry Pi 5).
const PAGE: usize = 16 * 1024;

pub struct LockedKey {
    ptr: NonNull<u8>,
    locked: bool,
}

// SAFETY : l'allocation appartient exclusivement à cette valeur et n'est
// modifiée qu'à la construction et à la destruction.
unsafe impl Send for LockedKey {}
unsafe impl Sync for LockedKey {}

fn layout() -> Layout {
    Layout::from_size_align(PAGE, PAGE).expect("constantes valides")
}

impl LockedKey {
    pub fn new(fill: impl FnOnce(&mut [u8; KEY_LEN])) -> Self {
        // SAFETY : la taille du layout est non nulle.
        let raw = unsafe { alloc_zeroed(layout()) };
        let ptr = NonNull::new(raw).unwrap_or_else(|| handle_alloc_error(layout()));
        let locked = lock(ptr.as_ptr());
        // SAFETY : l'allocation fait au moins KEY_LEN octets, alignée et initialisée.
        fill(unsafe { &mut *ptr.as_ptr().cast::<[u8; KEY_LEN]>() });
        Self { ptr, locked }
    }

    pub fn bytes(&self) -> &[u8; KEY_LEN] {
        // SAFETY : voir `new`.
        unsafe { &*self.ptr.as_ptr().cast::<[u8; KEY_LEN]>() }
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedKey {
    fn drop(&mut self) {
        // SAFETY : la page entière nous appartient jusqu'au dealloc.
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr(), PAGE).zeroize();
        }
        if self.locked {
            unlock(self.ptr.as_ptr());
        }
        // SAFETY : même layout qu'à l'allocation.
        unsafe { dealloc(self.ptr.as_ptr(), layout()) }
    }
}

#[cfg(unix)]
fn lock(ptr: *mut u8) -> bool {
    // SAFETY : plage valide, issue de notre allocation.
    unsafe {
        #[cfg(target_os = "linux")]
        libc::madvise(ptr.cast(), PAGE, libc::MADV_DONTDUMP);
        libc::mlock(ptr.cast(), PAGE) == 0
    }
}

#[cfg(unix)]
fn unlock(ptr: *mut u8) {
    // SAFETY : plage précédemment verrouillée. MADV_DODUMP restaure l'état initial.
    unsafe {
        #[cfg(target_os = "linux")]
        libc::madvise(ptr.cast(), PAGE, libc::MADV_DODUMP);
        libc::munlock(ptr.cast(), PAGE);
    }
}

#[cfg(windows)]
fn lock(ptr: *mut u8) -> bool {
    // SAFETY : plage valide, issue de notre allocation.
    unsafe { windows_sys::Win32::System::Memory::VirtualLock(ptr.cast(), PAGE) != 0 }
}

#[cfg(windows)]
fn unlock(ptr: *mut u8) {
    // SAFETY : plage précédemment verrouillée.
    unsafe {
        windows_sys::Win32::System::Memory::VirtualUnlock(ptr.cast(), PAGE);
    }
}
