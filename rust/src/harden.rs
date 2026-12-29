//! Durcissement du processus : pas de core dump, pas d'attache d'un
//! débogueur par un autre processus du même utilisateur.

use pyo3::prelude::*;

/// Retourne `true` si toutes les protections disponibles ont été appliquées.
#[pyfunction]
pub fn harden_process() -> bool {
    #[cfg(unix)]
    {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY : pointeur vers une structure locale valide.
        let mut ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) == 0 };
        #[cfg(target_os = "linux")]
        {
            // SAFETY : PR_SET_DUMPABLE ne prend que des entiers.
            ok &= unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 };
        }
        ok
    }
    #[cfg(not(unix))]
    {
        false
    }
}
