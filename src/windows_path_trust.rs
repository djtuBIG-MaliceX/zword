use anyhow::{Context, Result, bail, ensure};
use std::path::{Path, PathBuf};

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_profile {
    use super::*;
    use std::ffi::{OsStr, c_void};
    use std::fs::{self, File, OpenOptions};
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAccessAllowedAce,
        AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, CreateWellKnownSid,
        DACL_SECURITY_INFORMATION, GetAce, GetLengthSid, GetTokenInformation, INHERIT_ONLY_ACE,
        InitializeAcl, IsValidAcl, IsValidSid, LookupAccountNameW, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, TOKEN_QUERY, TOKEN_USER, TokenUser, WinAuthenticatedUserSid,
        WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinCreatorOwnerSid,
        WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_APPEND_DATA,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_EXECUTE, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx, GetVolumeInformationByHandleW,
        READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, FS_PERSISTENT_ACLS};

    struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn copy_sid(sid: PSID) -> Result<Vec<u8>> {
        ensure!(
            !sid.is_null() && unsafe { IsValidSid(sid) } != 0,
            "invalid security identifier"
        );
        let len = unsafe { GetLengthSid(sid) } as usize;
        ensure!(
            (8..=68).contains(&len),
            "invalid security identifier length"
        );
        Ok(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) }.to_vec())
    }

    fn current_user_sid() -> Result<Vec<u8>> {
        let mut handle = std::ptr::null_mut();
        let process = unsafe { GetCurrentProcess() };
        ensure!(
            unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut handle) } != 0,
            "cannot open current process token"
        );
        let token = Token(handle);
        let mut len = 0_u32;
        unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        ensure!(
            (std::mem::size_of::<TOKEN_USER>()..=4096).contains(&(len as usize)),
            "invalid current process user token"
        );
        let capacity = len;
        let mut data = vec![0_usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
        ensure!(
            unsafe {
                GetTokenInformation(token.0, TokenUser, data.as_mut_ptr().cast(), len, &mut len)
            } != 0,
            "cannot read current process user token"
        );
        ensure!(
            len <= capacity,
            "current process user token grew unexpectedly"
        );
        let user = unsafe { std::ptr::read(data.as_ptr().cast::<TOKEN_USER>()) };
        copy_sid(user.User.Sid)
    }

    fn well_known_sid(kind: i32) -> Result<Vec<u8>> {
        let mut sid = vec![0_usize; 68_usize.div_ceil(std::mem::size_of::<usize>())];
        let mut len = 68_u32;
        ensure!(
            unsafe {
                CreateWellKnownSid(
                    kind,
                    std::ptr::null_mut(),
                    sid.as_mut_ptr().cast(),
                    &mut len,
                )
            } != 0,
            "cannot construct a trusted Windows security identifier"
        );
        ensure!(len <= 68, "trusted security identifier grew unexpectedly");
        Ok(unsafe { std::slice::from_raw_parts(sid.as_ptr().cast::<u8>(), len as usize) }.to_vec())
    }

    fn trusted_installer_sid() -> Option<Vec<u8>> {
        let name: Vec<u16> = OsStr::new("NT SERVICE\\TrustedInstaller")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sid_len = 0_u32;
        let mut domain_len = 0_u32;
        let mut use_kind = 0_i32;
        unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut sid_len,
                std::ptr::null_mut(),
                &mut domain_len,
                &mut use_kind,
            )
        };
        if sid_len == 0 || sid_len > 68 || domain_len > 1024 {
            return None;
        }
        let sid_capacity = sid_len;
        let mut sid = vec![0_usize; (sid_len as usize).div_ceil(std::mem::size_of::<usize>())];
        let mut domain = vec![0_u16; domain_len.max(1) as usize];
        if unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                name.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut use_kind,
            )
        } == 0
        {
            return None;
        }
        if sid_len > sid_capacity {
            return None;
        }
        Some(
            unsafe { std::slice::from_raw_parts(sid.as_ptr().cast::<u8>(), sid_len as usize) }
                .to_vec(),
        )
    }

    fn trusted_sids() -> Result<Vec<Vec<u8>>> {
        let mut sids = vec![
            current_user_sid()?,
            well_known_sid(WinLocalSystemSid)?,
            well_known_sid(WinBuiltinAdministratorsSid)?,
        ];
        if let Some(sid) = trusted_installer_sid() {
            sids.push(sid);
        }
        Ok(sids)
    }

    fn trusted_sid(sid: PSID, trusted: &[Vec<u8>]) -> bool {
        copy_sid(sid).is_ok_and(|candidate| trusted.contains(&candidate))
    }

    #[derive(Clone, Copy)]
    enum Rule {
        AncestorDirectory,
        OutputDirectory,
        FutureChildMutation,
        ConfidentialDirectory,
        Executable,
        PrivateFile,
    }

    fn trusted_acl(file: &File, rule: Rule, trusted: &[Vec<u8>]) -> Result<()> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut acl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut acl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        let _descriptor = Descriptor(descriptor);
        ensure!(
            status == 0,
            "cannot inspect Windows path permissions ({status})"
        );
        ensure!(
            trusted_sid(owner, trusted),
            "Windows path has an untrusted owner"
        );
        let owner_rights = well_known_sid(WinCreatorOwnerRightsSid)?;
        let creator_owner = if matches!(
            rule,
            Rule::ConfidentialDirectory | Rule::FutureChildMutation
        ) {
            Some(well_known_sid(WinCreatorOwnerSid)?)
        } else {
            None
        };
        ensure!(
            !acl.is_null(),
            "Windows path has an unprotected access list"
        );
        ensure!(
            unsafe { IsValidAcl(acl) } != 0,
            "path has an invalid access list"
        );
        let acl_header = unsafe { std::ptr::read_unaligned(acl) };
        let acl_size = acl_header.AclSize as usize;
        ensure!(
            acl_size >= std::mem::size_of::<ACL>(),
            "Windows path has an invalid access list"
        );
        let replacement = DELETE
            | WRITE_DAC
            | WRITE_OWNER
            | FILE_WRITE_ATTRIBUTES
            | FILE_WRITE_EA
            | GENERIC_WRITE
            | GENERIC_ALL;
        let dangerous = match rule {
            Rule::AncestorDirectory => replacement | FILE_DELETE_CHILD | FILE_ADD_FILE,
            Rule::OutputDirectory | Rule::FutureChildMutation => {
                replacement | FILE_DELETE_CHILD | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY
            }
            Rule::ConfidentialDirectory => {
                replacement
                    | FILE_DELETE_CHILD
                    | FILE_ADD_FILE
                    | FILE_ADD_SUBDIRECTORY
                    | FILE_READ_DATA
                    | FILE_EXECUTE
                    | GENERIC_READ
                    | GENERIC_EXECUTE
            }
            Rule::Executable => {
                replacement
                    | FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
            }
            Rule::PrivateFile => {
                replacement
                    | FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
                    | FILE_READ_DATA
                    | FILE_EXECUTE
                    | GENERIC_READ
                    | GENERIC_EXECUTE
            }
        };
        // A default NTFS volume root grants `Authenticated Users` modify, and
        // every directory below it inherits that grant. That is the stock
        // shape of a default installation, so it must not make a generated
        // directory or a store unusable. The directory this tool creates is
        // protected by its own access list once it exists, and a private file
        // or a confidential directory is still checked without this
        // allowance.
        let default_container_principal = if matches!(
            rule,
            Rule::AncestorDirectory | Rule::OutputDirectory | Rule::FutureChildMutation
        ) {
            Some(well_known_sid(WinAuthenticatedUserSid)?)
        } else {
            None
        };
        let base = acl as usize;
        let end = base
            .checked_add(acl_size)
            .context("invalid access list size")?;
        for index in 0..acl_header.AceCount as u32 {
            let mut raw: *mut c_void = std::ptr::null_mut();
            ensure!(
                unsafe { GetAce(acl, index, &mut raw) } != 0,
                "cannot inspect Windows path access rule"
            );
            let address = raw as usize;
            ensure!(
                address >= base
                    && address
                        .checked_add(std::mem::size_of::<ACE_HEADER>())
                        .is_some_and(|v| v <= end),
                "Windows path has an invalid access rule"
            );
            let header = unsafe { std::ptr::read_unaligned(raw.cast::<ACE_HEADER>()) };
            let size = header.AceSize as usize;
            ensure!(
                size >= std::mem::size_of::<ACE_HEADER>()
                    && address.checked_add(size).is_some_and(|v| v <= end),
                "Windows path has an invalid access rule size"
            );
            if header.AceFlags as u32 & INHERIT_ONLY_ACE != 0
                && !matches!(
                    rule,
                    Rule::ConfidentialDirectory | Rule::FutureChildMutation
                )
            {
                continue;
            }
            match header.AceType {
                0 => {
                    ensure!(size >= 16, "Windows path has a truncated access rule");
                    let ace = unsafe { std::ptr::read_unaligned(raw.cast::<ACCESS_ALLOWED_ACE>()) };
                    if ace.Mask & dangerous == 0 {
                        continue;
                    }
                    let sid_bytes = unsafe { raw.cast::<u8>().add(8) };
                    let count_byte = unsafe { sid_bytes.add(1) };
                    let count = unsafe { *count_byte } as usize;
                    ensure!(
                        count <= 15 && 8 + 4 * count <= size - 8,
                        "Windows path has an invalid access rule principal"
                    );
                    let candidate = copy_sid(sid_bytes.cast())?;
                    ensure!(
                        trusted.contains(&candidate)
                            || default_container_principal.as_ref() == Some(&candidate)
                            || candidate == owner_rights
                            || (header.AceFlags as u32 & INHERIT_ONLY_ACE != 0
                                && creator_owner.as_ref() == Some(&candidate)),
                        "{}",
                        if matches!(rule, Rule::ConfidentialDirectory) {
                            "Windows confidential directory grants read or mutation rights to another principal"
                        } else {
                            "Windows path grants replacement rights to another principal"
                        }
                    );
                }
                1 | 2 | 3 => {}
                _ => bail!("Windows path has an unsupported access rule"),
            }
        }
        Ok(())
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Identity(u64, [u8; 16]);

    fn identity(file: &File) -> Result<Identity> {
        let mut info = FILE_ID_INFO::default();
        ensure!(
            unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle().cast(),
                    FileIdInfo,
                    (&mut info as *mut FILE_ID_INFO).cast(),
                    std::mem::size_of::<FILE_ID_INFO>() as u32,
                )
            } != 0,
            "cannot bind Windows path file identity"
        );
        Ok(Identity(info.VolumeSerialNumber, info.FileId.Identifier))
    }

    fn open(path: &Path, directory: bool, share: u32) -> Result<File> {
        let flags = FILE_FLAG_OPEN_REPARSE_POINT
            | if directory {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            };
        let access =
            READ_CONTROL | FILE_READ_ATTRIBUTES | if directory { 0 } else { FILE_READ_DATA };
        let mut options = OpenOptions::new();
        options
            .access_mode(access)
            .share_mode(share)
            .custom_flags(flags);
        let file = options
            .open(path)
            .with_context(|| format!("opening Windows path {}", path.display()))?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Windows path uses a reparse point"
        );
        ensure!(
            if directory {
                metadata.is_dir()
            } else {
                metadata.is_file()
            },
            "Windows path has the wrong file kind"
        );
        Ok(file)
    }

    struct Held {
        path: PathBuf,
        directory: bool,
        rule: Rule,
        share: u32,
        identity: Identity,
        _file: File,
    }

    pub struct Pin {
        held: Vec<Held>,
        trusted: Vec<Vec<u8>>,
    }

    pub fn accepts_drive_type(kind: u32) -> bool {
        kind == DRIVE_FIXED
    }

    pub fn accepts_volume_flags(flags: u32) -> bool {
        flags & FS_PERSISTENT_ACLS != 0
    }

    fn ensure_fixed_drive(path: &Path) -> Result<()> {
        ensure!(path.is_absolute(), "path is not absolute");
        ensure!(
            path.components().all(|component| matches!(
                component,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )),
            "path contains a noncanonical component"
        );
        let drive = match path.components().next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
                _ => bail!("path must be on a fixed local Windows drive"),
            },
            _ => bail!("path must be on a fixed local Windows drive"),
        };
        let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
        ensure!(
            accepts_drive_type(unsafe { GetDriveTypeW(root.as_ptr()) }),
            "path must be on a fixed local Windows drive"
        );
        Ok(())
    }

    fn ensure_acl_volume(file: &File) -> Result<()> {
        let mut flags = 0_u32;
        ensure!(
            unsafe {
                GetVolumeInformationByHandleW(
                    file.as_raw_handle().cast(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut flags,
                    std::ptr::null_mut(),
                    0,
                )
            } != 0
                && accepts_volume_flags(flags),
            "path must be on a Windows volume with persistent ACLs"
        );
        Ok(())
    }

    impl Pin {
        pub fn new(path: &Path) -> Result<Self> {
            ensure_fixed_drive(path).context("debug profile program")?;
            let trusted = trusted_sids()?;
            let mut held = Vec::new();
            let mut directories: Vec<&Path> = path.ancestors().skip(1).collect();
            directories.reverse();
            for directory in directories {
                let file = open(directory, true, FILE_SHARE_READ)?;
                if held.is_empty() {
                    ensure_acl_volume(&file)?;
                }
                trusted_acl(&file, Rule::AncestorDirectory, &trusted)
                    .with_context(|| format!("Windows path {}", directory.display()))?;
                held.push(Held {
                    path: directory.to_path_buf(),
                    directory: true,
                    rule: Rule::AncestorDirectory,
                    share: FILE_SHARE_READ,
                    identity: identity(&file)?,
                    _file: file,
                });
            }
            let file = open(path, false, FILE_SHARE_READ)?;
            trusted_acl(&file, Rule::Executable, &trusted)
                .with_context(|| format!("Windows path {}", path.display()))?;
            held.push(Held {
                path: path.to_path_buf(),
                directory: false,
                rule: Rule::Executable,
                share: FILE_SHARE_READ,
                identity: identity(&file)?,
                _file: file,
            });
            let pin = Self { held, trusted };
            pin.verify()?;
            Ok(pin)
        }

        pub fn verify(&self) -> Result<()> {
            for item in &self.held {
                let current = open(&item.path, item.directory, item.share)?;
                trusted_acl(&current, item.rule, &self.trusted)?;
                ensure!(
                    identity(&current)? == item.identity,
                    "Windows path changed since admission"
                );
            }
            Ok(())
        }
    }

    pub fn preflight_output_directory(path: &Path) -> Result<(PathBuf, Pin)> {
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        ensure_fixed_drive(&path).context("generated output directory")?;
        let trusted = trusted_sids()?;
        let mut held: Vec<Held> = Vec::new();
        let mut directories: Vec<&Path> = path.ancestors().collect();
        directories.reverse();
        for directory in directories {
            match fs::symlink_metadata(directory) {
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    let parent = held
                        .last_mut()
                        .context("generated output drive root is missing")?;
                    trusted_acl(&parent._file, Rule::OutputDirectory, &trusted).with_context(
                        || {
                            format!(
                                "generated output parent {} permits untrusted child creation",
                                parent.path.display()
                            )
                        },
                    )?;
                    parent.rule = Rule::OutputDirectory;
                    break;
                }
                Err(error) => return Err(error).context("inspecting generated output path"),
            }
            let rule = if directory == path {
                Rule::OutputDirectory
            } else {
                Rule::AncestorDirectory
            };
            let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
            let file = open(directory, true, share)?;
            if held.is_empty() {
                ensure_acl_volume(&file)?;
            }
            trusted_acl(&file, rule, &trusted)
                .with_context(|| format!("generated output path {}", directory.display()))?;
            held.push(Held {
                path: directory.to_path_buf(),
                directory: true,
                rule,
                share,
                identity: identity(&file)?,
                _file: file,
            });
        }
        let pin = Pin { held, trusted };
        pin.verify()?;
        Ok((path, pin))
    }

    pub struct OutputDirectoryPin {
        path: PathBuf,
        pin: Pin,
    }

    impl OutputDirectoryPin {
        pub fn new(path: &Path) -> Result<Self> {
            let path = std::fs::canonicalize(path)?;
            ensure_fixed_drive(&path).context("generated output directory")?;
            let trusted = trusted_sids()?;
            let mut held = Vec::new();
            let mut directories: Vec<&Path> = path.ancestors().collect();
            directories.reverse();
            for directory in directories {
                let rule = if directory == path {
                    Rule::OutputDirectory
                } else {
                    Rule::AncestorDirectory
                };
                let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
                let file = open(directory, true, share)?;
                if held.is_empty() {
                    ensure_acl_volume(&file)?;
                }
                trusted_acl(&file, rule, &trusted)
                    .with_context(|| format!("generated output path {}", directory.display()))?;
                held.push(Held {
                    path: directory.to_path_buf(),
                    directory: true,
                    rule,
                    share,
                    identity: identity(&file)?,
                    _file: file,
                });
            }
            let pin = Pin { held, trusted };
            pin.verify()?;
            Ok(Self { path, pin })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn verify(&self) -> Result<()> {
            self.pin.verify()
        }
    }

    pub fn verify_private_file(file: &File) -> Result<()> {
        trusted_acl(file, Rule::PrivateFile, &trusted_sids()?)
    }

    pub fn verify_confidential_directory(path: &Path) -> Result<()> {
        preflight_confidential_directory(path)?;
        let pin = OutputDirectoryPin::new(path)?;
        let file = open(pin.path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
        trusted_acl(&file, Rule::ConfidentialDirectory, &trusted_sids()?)
            .with_context(|| format!("confidential directory {}", pin.path().display()))?;
        pin.verify()
    }

    pub fn preflight_confidential_directory(path: &Path) -> Result<()> {
        let (path, pin) = preflight_output_directory(path)?;
        let nearest = pin
            .held
            .last()
            .context("confidential directory drive root is missing")?;
        if nearest.path != path {
            trusted_acl(&nearest._file, Rule::FutureChildMutation, &pin.trusted).with_context(
                || format!("confidential directory parent {}", nearest.path.display()),
            )?;
        }
        Ok(())
    }

    pub fn admit_or_protect_empty_confidential_directory(path: &Path) -> Result<()> {
        preflight_confidential_directory(path)?;
        let pin = OutputDirectoryPin::new(path)?;
        let trusted = trusted_sids()?;
        let current = open(pin.path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
        if trusted_acl(&current, Rule::ConfidentialDirectory, &trusted).is_ok() {
            return pin.verify();
        }
        ensure!(
            fs::read_dir(pin.path())?.next().is_none(),
            "nonempty confidential directory has a public ACL; move it to an owner-only location"
        );
        let mut options = OpenOptions::new();
        options
            .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        let mutator = options.open(pin.path())?;
        ensure!(
            identity(&mutator)? == identity(&current)?,
            "confidential directory changed during ACL repair"
        );
        ensure!(
            mutator.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "confidential directory uses a reparse point"
        );
        ensure!(
            fs::read_dir(pin.path())?.next().is_none(),
            "confidential directory gained entries before ACL repair"
        );
        let mut storage = vec![0_usize; 128];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        let bytes = (storage.len() * std::mem::size_of::<usize>()) as u32;
        ensure!(
            unsafe { InitializeAcl(acl, bytes, ACL_REVISION) } != 0,
            "cannot initialize private directory access list"
        );
        for sid in trusted.iter().take(3) {
            let mut aligned = vec![0_usize; sid.len().div_ceil(std::mem::size_of::<usize>())];
            unsafe {
                std::ptr::copy_nonoverlapping(
                    sid.as_ptr(),
                    aligned.as_mut_ptr().cast::<u8>(),
                    sid.len(),
                )
            };
            ensure!(
                unsafe {
                    AddAccessAllowedAceEx(
                        acl,
                        ACL_REVISION,
                        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                        FILE_ALL_ACCESS,
                        aligned.as_mut_ptr().cast(),
                    )
                } != 0,
                "cannot add trusted directory principal"
            );
        }
        let status = unsafe {
            SetSecurityInfo(
                mutator.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null(),
            )
        };
        ensure!(
            status == 0,
            "cannot protect directory access list ({status})"
        );
        trusted_acl(&mutator, Rule::ConfidentialDirectory, &trusted)?;
        ensure!(
            fs::read_dir(pin.path())?.next().is_none(),
            "confidential directory gained entries during ACL repair"
        );
        pin.verify()
    }

    pub fn protect_empty_file(file: &File) -> Result<()> {
        ensure!(
            file.metadata()?.len() == 0,
            "cannot protect a generated file after payload bytes were written"
        );
        let trusted = trusted_sids()?;
        let mut storage = vec![0_usize; 128];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        let bytes = (storage.len() * std::mem::size_of::<usize>()) as u32;
        ensure!(
            unsafe { InitializeAcl(acl, bytes, ACL_REVISION) } != 0,
            "cannot initialize private generated-file access list"
        );
        for sid in trusted.iter().take(3) {
            let mut aligned = vec![0_usize; sid.len().div_ceil(std::mem::size_of::<usize>())];
            unsafe {
                std::ptr::copy_nonoverlapping(
                    sid.as_ptr(),
                    aligned.as_mut_ptr().cast::<u8>(),
                    sid.len(),
                )
            };
            ensure!(
                unsafe {
                    AddAccessAllowedAce(
                        acl,
                        ACL_REVISION,
                        FILE_ALL_ACCESS,
                        aligned.as_mut_ptr().cast(),
                    )
                } != 0,
                "cannot add trusted generated-file principal"
            );
        }
        let status = unsafe {
            SetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null(),
            )
        };
        ensure!(
            status == 0,
            "cannot protect generated-file access list ({status})"
        );
        verify_private_file(file)
    }

    pub fn create_private_generated_file(path: &Path) -> Result<File> {
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .access_mode(FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let created = options.open(path)?;
        let original = identity(&created)?;
        if let Err(error) = protect_empty_file(&created) {
            drop(created);
            let _ = std::fs::remove_file(path);
            return Err(error);
        }
        drop(created);
        let mut reopened = OpenOptions::new();
        reopened
            .write(true)
            .access_mode(
                FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES | READ_CONTROL,
            )
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = reopened.open(path)?;
        ensure!(
            identity(&file)? == original,
            "generated temporary file changed before writing"
        );
        verify_private_file(&file)?;
        Ok(file)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;
        use windows_sys::Win32::Security::{WinCreatorOwnerRightsSid, WinWorldSid};

        #[test]
        fn generated_file_handle_can_be_sealed_after_writing() -> Result<()> {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let root =
                PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?).join(
                    format!("zword-generated-file-seal-{}-{stamp}", std::process::id()),
                );
            fs::create_dir(&root)?;
            admit_or_protect_empty_confidential_directory(&root)?;
            let path = root.join("input.bin");
            let mut file = create_private_generated_file(&path)?;
            file.write_all(b"original binary bytes")?;
            crate::snapshot_verify::seal_private(&file)?;
            verify_private_file(&file)?;
            drop(file);
            fs::remove_dir_all(root)?;
            Ok(())
        }

        #[test]
        fn owner_rights_ace_does_not_make_an_untrusted_owner_trusted() -> Result<()> {
            let trusted = trusted_sids()?;
            let owner_rights = well_known_sid(WinCreatorOwnerRightsSid)?;
            let everyone = well_known_sid(WinWorldSid)?;
            let current_user = current_user_sid()?;
            assert!(!trusted.contains(&owner_rights));
            assert!(!trusted.contains(&everyone));
            assert!(trusted.contains(&current_user));
            Ok(())
        }

        #[test]
        fn protected_empty_stage_removes_inherited_public_read_before_bytes() -> Result<()> {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let root =
                PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?).join(
                    format!("zword-protected-stage-{}-{stamp}", std::process::id()),
                );
            fs::create_dir(&root)?;
            let grant = std::process::Command::new("icacls")
                .arg(&root)
                .arg("/grant")
                .arg("*S-1-1-0:(OI)(CI)(R)")
                .output()?;
            ensure!(
                grant.status.success(),
                "icacls failed: {}",
                String::from_utf8_lossy(&grant.stderr)
            );
            let path = root.join("empty.stage");
            let mut options = OpenOptions::new();
            options
                .write(true)
                .create_new(true)
                .access_mode(FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let file = options.open(&path)?;
            ensure!(
                verify_private_file(&file).is_err(),
                "public inherited ACL was missed"
            );
            protect_empty_file(&file)?;
            verify_private_file(&file)?;
            assert_eq!(file.metadata()?.len(), 0);
            drop(file);
            verify_private_file(&File::open(&path)?)?;
            fs::remove_dir_all(root)?;
            Ok(())
        }

        #[test]
        fn confidential_directory_rejects_inherited_public_read() -> Result<()> {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?)
                .join(format!(
                    "zword-confidential-directory-{}-{stamp}",
                    std::process::id()
                ));
            fs::create_dir(&root)?;
            let grant = std::process::Command::new("icacls")
                .arg(&root)
                .arg("/grant")
                .arg("*S-1-1-0:(OI)(CI)(R)")
                .output()?;
            ensure!(
                grant.status.success(),
                "icacls failed: {}",
                String::from_utf8_lossy(&grant.stderr)
            );
            let child = root.join("store");
            fs::create_dir(&child)?;
            ensure!(
                verify_confidential_directory(&child).is_err(),
                "public inherited directory read was admitted"
            );
            admit_or_protect_empty_confidential_directory(&child)?;
            verify_confidential_directory(&child)?;
            let record = child.join("record");
            fs::write(&record, b"private")?;
            verify_private_file(&File::open(&record)?)?;
            fs::remove_dir_all(root)?;
            Ok(())
        }

        #[test]
        fn local_appdata_empty_directory_can_be_made_private() -> Result<()> {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let root =
                PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?).join(
                    format!("zword-private-directory-{}-{stamp}", std::process::id()),
                );
            fs::create_dir(&root)?;
            let result = admit_or_protect_empty_confidential_directory(&root)
                .and_then(|()| verify_confidential_directory(&root));
            fs::remove_dir_all(root)?;
            result
        }

        #[test]
        fn confidential_preflight_rejects_inherited_future_child_mutation() -> Result<()> {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?)
                .join(format!("zword-future-child-{}-{stamp}", std::process::id()));
            fs::create_dir(&parent)?;
            let grant = std::process::Command::new("icacls")
                .arg(&parent)
                .arg("/grant")
                .arg("*S-1-1-0:(OI)(CI)(IO)(M)")
                .output()?;
            ensure!(
                grant.status.success(),
                "icacls failed: {}",
                String::from_utf8_lossy(&grant.stderr)
            );
            ensure!(
                preflight_confidential_directory(&parent.join("store")).is_err(),
                "future-child mutation ACE was admitted"
            );
            fs::remove_dir_all(parent)?;
            Ok(())
        }

        #[test]
        fn default_authenticated_users_modify_ancestor_is_admitted() -> Result<()> {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?)
                .join(format!("zword-default-acl-{}-{stamp}", std::process::id()));
            fs::create_dir(&parent)?;
            // A default NTFS volume root grants Authenticated Users modify and
            // its children inherit the grant.
            let grant = std::process::Command::new("icacls")
                .arg(&parent)
                .arg("/grant")
                .arg("*S-1-5-11:(OI)(CI)(M)")
                .output()?;
            ensure!(
                grant.status.success(),
                "icacls failed: {}",
                String::from_utf8_lossy(&grant.stderr)
            );
            let child = parent.join("store");
            fs::create_dir(&child)?;
            let result = admit_or_protect_empty_confidential_directory(&child)
                .and_then(|()| verify_confidential_directory(&child));
            fs::remove_dir_all(&parent)?;
            result
        }

        #[test]
        fn confidential_directory_rejects_authenticated_users_write() -> Result<()> {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?)
                .join(format!("zword-public-write-{}-{stamp}", std::process::id()));
            fs::create_dir(&parent)?;
            let grant = std::process::Command::new("icacls")
                .arg(&parent)
                .arg("/grant")
                .arg("*S-1-5-11:(OI)(CI)(M)")
                .output()?;
            ensure!(
                grant.status.success(),
                "icacls failed: {}",
                String::from_utf8_lossy(&grant.stderr)
            );
            let child = parent.join("store");
            fs::create_dir(&child)?;
            ensure!(
                verify_confidential_directory(&child).is_err(),
                "an authenticated-users write ACE made a confidential directory trusted"
            );
            fs::remove_dir_all(parent)?;
            Ok(())
        }
    }
}
