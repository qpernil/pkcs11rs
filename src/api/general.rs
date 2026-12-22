use super::output::Output;
use crate::*;

pub(super) fn session_function_not_supported(session_handle: CK_SESSION_HANDLE) -> CK_RV {
    let result: Result<(), Error> = with_session_context(session_handle, |ctx| {
        ctx._get_session(session_handle)?;
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    });
    map(result)
}

pub(super) fn session_function_not_parallel(session_handle: CK_SESSION_HANDLE) -> CK_RV {
    let result: Result<(), Error> = with_session_context(session_handle, |ctx| {
        ctx._get_session(session_handle)?;
        Err(CKR_FUNCTION_NOT_PARALLEL.into())
    });
    map(result)
}

ffi_entry_point! {
    pub fn C_Initialize(
        init_args: CK_VOID_PTR,
    ) -> CK_RV {
        log!(2, "C_Initialize called with {:?}", init_args);
        let explicit_configuration = match validate_initialize_args(init_args) {
            Ok(configuration) => configuration,
            Err(rv) => return rv,
        };
        let configuration = match ModuleConfiguration::resolve(explicit_configuration) {
            Ok(configuration) => configuration,
            Err(error) => return error.into(),
        };
        match lock_context_write() {
            Ok(mut guard) => match guard.as_mut() {
                Some(_) => CKR_CRYPTOKI_ALREADY_INITIALIZED as CK_RV,
                None => match ModuleContext::new_with_configuration(configuration) {
                    Ok(context) => {
                        *guard = Some(context);
                        CKR_OK as CK_RV
                    }
                    Err(error) => error.into(),
                },
            },
            Err(e) => e.into(),
        }
    }
}

fn validate_initialize_args(init_args: CK_VOID_PTR) -> Result<Option<JsonConfiguration>, CK_RV> {
    if init_args.is_null() {
        return Ok(None);
    }

    // SAFETY: The caller keeps init_args initialized and immutable for the call. The helper
    // checks alignment.
    let args = unsafe { _as_ref(init_args.cast::<CK_C_INITIALIZE_ARGS>()) }?;
    let configuration =
        // SAFETY: C_Initialize accepts a null reserved field or a caller-owned string valid
        // until initialization returns.
        match unsafe { JsonConfiguration::from_reserved(args.pReserved) }.map_err(CK_RV::from)? {
            ReservedConfiguration::Empty | ReservedConfiguration::Opaque => None,
            ReservedConfiguration::Json(configuration) => Some(*configuration),
        };

    let callbacks = [
        args.CreateMutex.is_some(),
        args.DestroyMutex.is_some(),
        args.LockMutex.is_some(),
        args.UnlockMutex.is_some(),
    ];
    let any_callbacks = callbacks.iter().any(|present| *present);
    let all_callbacks = callbacks.iter().all(|present| *present);
    if any_callbacks != all_callbacks {
        return Err(CKR_ARGUMENTS_BAD as CK_RV);
    }

    let known_flags = (CKF_LIBRARY_CANT_CREATE_OS_THREADS | CKF_OS_LOCKING_OK) as CK_FLAGS;
    if args.flags & !known_flags != 0 {
        return Err(CKR_ARGUMENTS_BAD as CK_RV);
    }

    if all_callbacks && args.flags & CKF_OS_LOCKING_OK as CK_FLAGS == 0 {
        return Err(CKR_CANT_LOCK as CK_RV);
    }

    Ok(configuration)
}

ffi_entry_point! {
    pub fn C_Finalize(
        pReserved: *mut ::std::os::raw::c_void,
    ) -> CK_RV {
        log!(2, "C_Finalize called with {:?}", pReserved);
        if !pReserved.is_null() {
            return CKR_ARGUMENTS_BAD.into();
        }
        match lock_context_write() {
            Ok(mut guard) => match guard.as_mut() {
                Some(ctx) => {
                    let mut logout_failed = false;
                    match ctx.slot_contexts.read() {
                        Ok(slot_contexts) => {
                            for child in slot_contexts.values() {
                                let Ok(mut child) = child.lock() else {
                                    logout_failed = true;
                                    continue;
                                };
                                if child.login_role.is_some() {
                                    let slot_id = child.slot_id;
                                    if child.logout_slot(slot_id).is_err() {
                                        child.clear_login_state(
                                            slot_id,
                                            "C_Finalize logout failed",
                                        );
                                        logout_failed = true;
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            logout_failed = true;
                        }
                    }
                    *guard = None;
                    if logout_failed {
                        CKR_FUNCTION_FAILED as CK_RV
                    } else {
                        CKR_OK as CK_RV
                    }
                }
                None => CKR_CRYPTOKI_NOT_INITIALIZED as CK_RV,
            },
            Err(e) => e.into(),
        }
    }
}

// The public generated declarations and function-list entries are unsafe. The
// handwritten implementations stay in this private module and validate each
// caller-owned pointer before dereferencing it.
ffi_entry_point! {
    pub fn C_GetFunctionList(
        function_list: *mut *mut CK_FUNCTION_LIST,
    ) -> CK_RV {
        // SAFETY: The caller provides an exclusive result pointer slot.
        // The returned table is static and remains valid after the call.
        unsafe {
            log!(2, "C_GetFunctionList called with {:?}", function_list);
            match as_mut(function_list) {
                Ok(function_list) => {
                    *function_list = &super::interfaces::G_FUNCTION_LIST as *const CK_FUNCTION_LIST
                        as CK_FUNCTION_LIST_PTR;
                    log!(2, "C_GetFunctionList returning {:?}", *function_list);
                    CKR_OK as CK_RV
                }
                Err(error) => error.into(),
            }
        }
    }
}

fn get_info(info_ptr: CK_INFO_PTR) -> Result<(), Error> {
    // SAFETY: The caller grants exclusive access to info_ptr during this call. The helper checks
    // null and alignment.
    with_context(|ctx| ctx.get_info(unsafe { as_mut(info_ptr) }?))
}

ffi_entry_point! {
    pub fn C_GetInfo(
        info_ptr: *mut CK_INFO,
    ) -> CK_RV {
        log!(2, "C_GetInfo called with {:?}", info_ptr);
        map(get_info(info_ptr))
    }
}

fn discover_slot_ids(ctx: &ModuleContext, token_present: bool) -> Result<Vec<CK_SLOT_ID>, Error> {
    let initialized = ctx.init()?;
    ctx.refresh_discovery_after_init(initialized)?;
    let slot_contexts = ctx
        .slot_contexts
        .read()
        .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
    let mut keys = Vec::new();
    for (slot_id, child) in slot_contexts.iter() {
        let child = child.lock().map_err(|_| CKR_MUTEX_BAD)?;
        if ctx.slot_is_visible(&child)
            && (!token_present || child.slot.flags() & CKF_TOKEN_PRESENT as CK_FLAGS != 0)
        {
            keys.push(*slot_id);
        }
    }
    keys.sort();
    Ok(keys)
}

ffi_entry_point! {
    pub fn C_GetSlotList(
        token_present: ::std::os::raw::c_uchar,
        slot_list: *mut CK_SLOT_ID,
        count: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(2, "C_GetSlotList called with {:?}", (token_present, slot_list, count));
        map::<(), Error>((|| {
            // SAFETY: the caller lends a count slot and separate storage
            // for that many slot IDs, or a null pointer for a size query.
            let output = unsafe { Output::new(slot_list, count) }?;
            output.write(&get_slot_list(token_present != 0)?)
        })())
    }
}

fn get_slot_info(slotID: CK_SLOT_ID, info_ptr: CK_SLOT_INFO_PTR) -> Result<(), Error> {
    // SAFETY: The caller grants exclusive access to info_ptr during this call. The helper checks
    // null and alignment.
    let info = unsafe { as_mut(info_ptr) }?;
    with_slot_context(slotID, |ctx| ctx.get_slot(slotID)?.get_slot_info(info))
}

ffi_entry_point! {
    pub fn C_GetSlotInfo(
        slotID: CK_SLOT_ID,
        info_ptr: *mut CK_SLOT_INFO,
    ) -> CK_RV {
        log!(2, "C_GetSlotInfo called with {:?}", (slotID, info_ptr));
        map(get_slot_info(slotID, info_ptr))
    }
}

pub(crate) fn get_token_info(slotID: CK_SLOT_ID, info_ptr: CK_TOKEN_INFO_PTR) -> Result<(), Error> {
    // SAFETY: The caller grants exclusive access to info_ptr during this call. The helper checks
    // null and alignment.
    let info = unsafe { as_mut(info_ptr) }?;
    with_slot_context_mut(slotID, |ctx| {
        let slot = ctx.get_present_slot(slotID)?;
        slot.get_token_info(info)?;
        if slot.supports_protected_authentication_path(ctx.pinentry.as_ref()) {
            info.flags |= CKF_PROTECTED_AUTHENTICATION_PATH as CK_FLAGS;
        }
        info.ulMaxSessionCount = CK_EFFECTIVELY_INFINITE as CK_ULONG;
        info.ulSessionCount = ctx
            .sessions
            .values()
            .filter(|session| session.backend().slotID() == slotID)
            .count() as CK_ULONG;
        info.ulMaxRwSessionCount = CK_EFFECTIVELY_INFINITE as CK_ULONG;
        info.ulRwSessionCount = ctx
            .sessions
            .values()
            .filter(|session| {
                session.backend().slotID() == slotID
                    && session.backend().flags() & CKF_RW_SESSION as CK_FLAGS != 0
            })
            .count() as CK_ULONG;
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_GetTokenInfo(
        slotID: CK_SLOT_ID,
        info_ptr: *mut CK_TOKEN_INFO,
    ) -> CK_RV {
        log!(2, "C_GetTokenInfo called with {:?}", (slotID, info_ptr));
        map(get_token_info(slotID, info_ptr))
    }
}

ffi_entry_point! {
    pub fn C_WaitForSlotEvent(
        _flags: CK_FLAGS,
        _slot: *mut CK_SLOT_ID,
        _pReserved: *mut ::std::os::raw::c_void,
    ) -> CK_RV {
        map(with_context(|_| Err::<(), Error>(CKR_FUNCTION_NOT_SUPPORTED.into())))
    }
}

pub(crate) fn get_slot_list(token_present: bool) -> Result<Vec<CK_SLOT_ID>, Error> {
    with_context(|ctx| discover_slot_ids(ctx, token_present))
}
