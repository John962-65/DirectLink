use anyhow::{ensure, Result};
use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    process::Command,
    ptr::{addr_of_mut, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SE_FILE_OBJECT,
        },
        EqualSid, GetAce, GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
    },
    System::{
        SystemServices::ACCESS_ALLOWED_ACE_TYPE,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct LocalAllocation(*mut c_void);
impl LocalAllocation {
    fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: these Win32 APIs return allocations owned by LocalFree.
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct User(Vec<usize>);
impl User {
    fn current() -> Result<Self> {
        Self::of_process(unsafe { GetCurrentProcess() })
    }
    fn of_process(process: windows_sys::Win32::Foundation::HANDLE) -> Result<Self> {
        // SAFETY: the token handle is owned; GetTokenInformation supplies the required byte count.
        unsafe {
            let mut handle = null_mut();
            if OpenProcessToken(process, TOKEN_QUERY, &mut handle) == 0 {
                return Err(io::Error::last_os_error().into());
            }
            let handle = OwnedHandle::from_raw_handle(handle);
            let mut size = 0;
            GetTokenInformation(handle.as_raw_handle(), TokenUser, null_mut(), 0, &mut size);
            ensure!(
                size as usize >= size_of::<TOKEN_USER>(),
                "cannot identify Windows user"
            );
            let mut buf = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                handle.as_raw_handle(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                size,
                &mut size,
            ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            Ok(Self(buf))
        }
    }
    fn sid(&self) -> PSID {
        // SAFETY: this aligned allocation holds a successful TOKEN_USER result and its SID.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
    fn private_descriptor(&self, ace_flags: &str) -> Result<LocalAllocation> {
        unsafe {
            let mut raw = null_mut();
            ensure!(
                ConvertSidToStringSidW(self.sid(), &mut raw) != 0,
                "cannot convert account SID"
            );
            let _string = LocalAllocation(raw.cast());
            // The API guarantees a NUL-terminated UTF-16 SID.
            let mut len = 0;
            while *raw.add(len) != 0 {
                len += 1;
            }
            let sid = String::from_utf16(std::slice::from_raw_parts(raw, len))?;
            let sddl: Vec<_> = format!("O:{sid}D:P(A;{ace_flags};FA;;;{sid})\0")
                .encode_utf16()
                .collect();
            let mut sd = null_mut();
            ensure!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut sd,
                    null_mut()
                ) != 0,
                "cannot construct private ACL"
            );
            Ok(LocalAllocation(sd))
        }
    }
    fn verify(&self, f: &File) -> Result<()> {
        // SAFETY: owner, ACL and ACE pointers below remain valid while descriptor is alive.
        unsafe {
            let mut owner = null_mut();
            let mut acl: *mut ACL = null_mut();
            let mut raw = null_mut();
            let err = GetSecurityInfo(
                f.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut raw,
            );
            ensure!(
                err == 0,
                "cannot read private file ACL (Windows error {err})"
            );
            let _descriptor = LocalAllocation(raw);
            ensure!(
                !owner.is_null()
                    && EqualSid(owner, self.sid()) != 0
                    && !acl.is_null()
                    && (*acl).AceCount > 0,
                "private path must be owned by the current user and have a restricted ACL"
            );
            for i in 0..(*acl).AceCount {
                let mut ace = null_mut();
                ensure!(
                    GetAce(acl, u32::from(i), &mut ace) != 0 && !ace.is_null(),
                    "cannot read private ACE"
                );
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                ensure!(
                    u32::from((*ace).Header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                        && EqualSid(addr_of_mut!((*ace).SidStart).cast(), self.sid()) != 0,
                    "private path must grant access only to the current user"
                );
            }
        }
        Ok(())
    }
}
pub(super) fn private_dir(path: &Path) -> Result<()> {
    let user = User::current()?;
    let descriptor = user.private_descriptor("OICI")?;
    let path_w: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let sa = descriptor.security_attributes();
    // Apply the ACL at creation, before children can be opened or created.
    if unsafe { CreateDirectoryW(path_w.as_ptr(), &sa) } == 0 {
        let e = io::Error::last_os_error();
        if e.kind() != ErrorKind::AlreadyExists {
            return Err(e.into());
        }
    }
    let f = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "expected a private directory"
    );
    user.verify(&f)
}
pub(super) fn private_tempfile(dir: &Path) -> Result<tempfile::NamedTempFile> {
    let user = User::current()?;
    // Elevated tokens can otherwise assign the Administrators group as file owner.
    let descriptor = user.private_descriptor("")?;
    let sa = descriptor.security_attributes();
    let staged = tempfile::Builder::new().make_in(dir, |path| {
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: name and descriptor live through CreateFileW; File owns the new handle.
        unsafe {
            let handle = CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_TEMPORARY,
                null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(File::from_raw_handle(handle))
        }
    })?;
    user.verify(staged.as_file())?;
    Ok(staged)
}
pub(super) fn read_private(path: &Path) -> Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_file()
            && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && meta.len() <= 1024 * 1024,
        "invalid private file"
    );
    User::current()?.verify(&f)?;
    let mut bytes = Vec::new();
    f.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "private file too large");
    Ok(bytes)
}
pub(super) fn sync_directory(_: &Path) -> io::Result<()> {
    Ok(())
}
pub(super) fn attach_parent_lifetime(_: &mut Command) {}

/// A discovered pipe name alone cannot authenticate a bearer recipient.
pub(super) fn trusted_pipe_server(pipe: std::os::windows::io::RawHandle) -> Result<bool> {
    use windows_sys::Win32::{
        Security::{IsWellKnownSid, WinLocalSystemSid},
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };
    // The caller keeps the connected pipe alive. Only its specific server PID is inspected.
    unsafe {
        let mut pid = 0;
        ensure!(
            GetNamedPipeServerProcessId(pipe, &mut pid) != 0,
            "pipe server unavailable"
        );
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        ensure!(!process.is_null(), "pipe server identity unavailable");
        let process = OwnedHandle::from_raw_handle(process);
        let server = User::of_process(process.as_raw_handle())?;
        Ok(IsWellKnownSid(server.sid(), WinLocalSystemSid) != 0
            || EqualSid(server.sid(), User::current()?.sid()) != 0)
    }
}
