use super::*;

impl SlotContext {
    pub(crate) fn new(
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        token_objects: Vec<TokenObject>,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    ) -> Result<Self, Error> {
        Self::new_with_storage(
            slot_id,
            slot,
            token_objects,
            handles,
            pinentry,
            trust_store,
            Box::new(UnavailableStorageProvider),
        )
    }

    pub(crate) fn new_with_storage(
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        token_objects: Vec<TokenObject>,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
        token_storage: Box<dyn StorageProvider>,
    ) -> Result<Self, Error> {
        let mut slot = slot;
        slot.set_public_certificate_storage_enabled(token_storage.supports_mutation());
        let device = slot.device_context();
        let mut context = Self {
            slot,
            state: SlotState {
                slot_id,
                device,
                handles,
                pinentry,
                trust_store,
                token_storage,
                sessions: HashMap::new(),
                login_role: None,
                memory_objects: HashMap::new(),
                token_object_handles: HashMap::new(),
                backed_token_objects: HashMap::new(),
                backed_object_references: HashMap::new(),
                backed_object_handles: HashMap::new(),
                token_objects_error: None,
            },
        };
        let mut token_objects = token_objects;
        if token_objects
            .iter()
            .any(|object| object.class == CKO_PROFILE as CK_OBJECT_CLASS)
        {
            token_objects.retain(|object| object.class != CKO_PROFILE as CK_OBJECT_CLASS);
            token_objects.extend(context.slot.profile_objects(slot_id));
        }
        let stored = match context.stored_token_objects() {
            Ok(stored) => stored,
            Err(error) if context.slot.supports_yubihsm_management() => {
                // Device presence does not depend on auxiliary metadata validity.
                // Retain the error so object APIs cannot expose a partial inventory.
                let _ = context.state.finish_token_object_refresh(Err(error));
                return Ok(context);
            }
            Err(error) => return Err(error),
        };
        context.record_backed_objects(&stored);
        token_objects.extend(stored.into_iter().map(|(_, object)| object));
        if let Err(error) = context.reconcile_slot_token_objects(slot_id, token_objects) {
            if !context.slot.supports_yubihsm_management() {
                return Err(error);
            }
            let _ = context.state.finish_token_object_refresh(Err(error));
        }
        Ok(context)
    }

    fn stored_token_objects(
        &self,
    ) -> Result<Vec<(crate::storage::ContentReference, TokenObject)>, Error> {
        self.state.stored_token_objects(&*self.slot)
    }

    pub(crate) fn store_backed_object(
        &mut self,
        session_handle: CK_SESSION_HANDLE,
        object: TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        self.state
            .store_backed_object(&mut *self.slot, session_handle, object)
    }

    pub(crate) fn destroy_backed_object(
        &mut self,
        handle: CK_OBJECT_HANDLE,
        object: &TokenObject,
    ) -> Result<bool, Error> {
        self.state
            .destroy_backed_object(&mut *self.slot, handle, object)
    }

    pub(crate) fn replace_backed_object(
        &mut self,
        handle: CK_OBJECT_HANDLE,
        previous: &TokenObject,
        replacement: TokenObject,
    ) -> Result<bool, Error> {
        self.state
            .replace_backed_object(&mut *self.slot, handle, previous, replacement)
    }

    pub(crate) fn get_slot(&self, slot_id: CK_SLOT_ID) -> Result<&(dyn Slot + '_), Error> {
        self.state.get_slot(&*self.slot, slot_id)
    }

    pub(crate) fn get_present_slot(&self, slot_id: CK_SLOT_ID) -> Result<&(dyn Slot + '_), Error> {
        self.state.get_present_slot(&*self.slot, slot_id)
    }

    pub(crate) fn _get_slot_mut(
        &mut self,
        slot_id: CK_SLOT_ID,
    ) -> Result<&mut (dyn Slot + '_), Error> {
        self.state._get_slot_mut(&mut *self.slot, slot_id)
    }

    pub(crate) fn _get_session(
        &self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(&(dyn Slot + '_), &(dyn BackendSession + '_)), Error> {
        self.state._get_session(&*self.slot, session_handle)
    }

    pub(crate) fn session_details(
        &self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(CK_SLOT_ID, CK_FLAGS, bool), Error> {
        self.state.session_details(&*self.slot, session_handle)
    }

    pub(crate) fn login_role(&self, slot_id: CK_SLOT_ID) -> Option<LoginRole> {
        self.state.login_role(&*self.slot, slot_id)
    }

    pub(crate) fn is_slot_logged_in(&self, slot_id: CK_SLOT_ID) -> bool {
        self.state.is_slot_logged_in(&*self.slot, slot_id)
    }

    pub(crate) fn is_slot_user_logged_in(&self, slot_id: CK_SLOT_ID) -> bool {
        self.state.is_slot_user_logged_in(&*self.slot, slot_id)
    }

    pub(crate) fn reconcile_login_state(&mut self, slot_id: CK_SLOT_ID) {
        self.state.reconcile_login_state(&mut *self.slot, slot_id)
    }

    pub(crate) fn resolve_object(
        &self,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<TokenObject>, Error> {
        self.state.resolve_object(&*self.slot, handle)
    }

    pub(crate) fn resolve_object_ref(
        &self,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<Cow<'_, TokenObject>>, Error> {
        self.state.resolve_object_ref(&*self.slot, handle)
    }

    pub(crate) fn resolved_objects(&self) -> Result<Vec<(CK_OBJECT_HANDLE, TokenObject)>, Error> {
        self.state.resolved_objects(&*self.slot)
    }

    pub(crate) fn refresh_slot_token_objects(&mut self, slot_id: CK_SLOT_ID) -> Result<(), Error> {
        self.state
            .refresh_slot_token_objects(&mut *self.slot, slot_id)
    }

    pub(crate) fn refresh_slot_token_objects_with_rebindings(
        &mut self,
        slot_id: CK_SLOT_ID,
        rebindings: &[(CK_OBJECT_HANDLE, String)],
    ) -> Result<(), Error> {
        self.state
            .refresh_slot_token_objects_with_rebindings(&mut *self.slot, slot_id, rebindings)
    }

    pub(crate) fn init_token(
        &mut self,
        so_pin: &[u8],
        label: [CK_UTF8CHAR; 32],
    ) -> Result<(), Error> {
        self.state.init_token(&mut *self.slot, so_pin, label)
    }

    #[cfg(test)]
    pub(crate) fn set_token_storage_provider(
        &mut self,
        provider: Box<dyn StorageProvider>,
    ) -> Result<(), Error> {
        self.state
            .set_token_storage_provider(&mut *self.slot, provider)
    }

    pub(crate) fn insert_session_objects(
        &mut self,
        slot_id: CK_SLOT_ID,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(), Error> {
        self.state
            .insert_session_objects(&mut *self.slot, slot_id, session_handle)
    }

    pub(crate) fn logout_slot(&mut self, slot_id: CK_SLOT_ID) -> Result<(), Error> {
        self.state.logout_slot(&mut *self.slot, slot_id)
    }

    #[cfg(test)]
    pub(crate) fn close_slot_state(&mut self, slot_id: CK_SLOT_ID, remove_token_objects: bool) {
        self.state
            .close_slot_state(&mut *self.slot, slot_id, remove_token_objects)
    }
}

impl SlotState {
    fn token_storage_provider<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
    ) -> &'a dyn StorageProvider {
        slot.native_storage_provider()
            .unwrap_or(self.token_storage.as_ref())
    }

    fn stored_token_objects<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
    ) -> Result<Vec<(crate::storage::ContentReference, TokenObject)>, Error> {
        if slot.native_storage_objects_are_backend_managed() {
            return Ok(Vec::new());
        }
        stored_objects(self.token_storage_provider(slot), self.slot_id, true)
    }

    fn record_backed_objects(
        &mut self,
        objects: &[(crate::storage::ContentReference, TokenObject)],
    ) {
        self.backed_object_references.clear();
        self.backed_token_objects = objects
            .iter()
            .map(|(_, object)| (object.unique_id.clone(), object.clone()))
            .collect();
        for (reference, object) in objects {
            self.backed_object_references
                .insert(object.unique_id.clone(), reference.clone());
        }
        for (handle, locator) in &self.token_object_handles {
            if let Some(reference) = self.backed_object_references.get(&locator.unique_id) {
                self.backed_object_handles
                    .insert(*handle, reference.clone());
            }
        }
    }

    pub(crate) fn store_backed_object<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        session_handle: CK_SESSION_HANDLE,
        mut object: TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        if object.token {
            object.unique_id = crate::object::new_object_id()?;
        }
        let reference = if object.token {
            put_backed_object(self.token_storage_provider(slot), &object)?
        } else {
            let session = self.get_session_context(session_handle)?;
            put_backed_object(&session.storage, &object)?
        };
        if object.token {
            self.backed_object_references
                .insert(object.unique_id.clone(), reference.clone());
            let unique_id = object.unique_id.clone();
            self.refresh_slot_token_objects(slot, self.slot_id)?;
            let handle = self
                .token_object_handles
                .iter()
                .find_map(|(handle, locator)| (locator.unique_id == unique_id).then_some(*handle))
                .ok_or_else(|| Error::from(CKR_DEVICE_ERROR))?;
            self.backed_object_handles.insert(handle, reference);
            Ok(handle)
        } else {
            object.set_creator(session_handle, self.slot_id);
            let handle = self.insert_object(object)?;
            self.backed_object_handles.insert(handle, reference);
            Ok(handle)
        }
    }

    fn backed_reference_is_shared(
        &self,
        handle: CK_OBJECT_HANDLE,
        reference: &crate::storage::ContentReference,
        object: &TokenObject,
    ) -> bool {
        self.backed_object_handles
            .iter()
            .any(|(candidate, candidate_reference)| {
                if *candidate == handle || candidate_reference != reference {
                    return false;
                }
                if object.token {
                    self.token_object_handles.contains_key(candidate)
                } else {
                    self.memory_objects.get(candidate).is_some_and(|candidate| {
                        !candidate.token && candidate.creator_session == object.creator_session
                    })
                }
            })
    }

    pub(crate) fn destroy_backed_object<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        handle: CK_OBJECT_HANDLE,
        object: &TokenObject,
    ) -> Result<bool, Error> {
        let Some(reference) = self
            .backed_object_handles
            .get(&handle)
            .cloned()
            .or_else(|| {
                self.backed_object_references
                    .get(&object.unique_id)
                    .cloned()
            })
        else {
            return Ok(false);
        };
        let shared = self.backed_reference_is_shared(handle, &reference, object);
        let deleted = if shared {
            true
        } else if object.token {
            self.token_storage_provider(slot)
                .delete(&reference)
                .map_err(crate::backed_object::storage_error)?
        } else {
            let creator = object.creator_session.ok_or(CKR_DEVICE_ERROR)?;
            self.get_session_context(creator)?
                .storage
                .delete(&reference)
                .map_err(crate::backed_object::storage_error)?
        };
        if !deleted {
            return Err(CKR_DEVICE_ERROR.into());
        }
        self.backed_object_handles.remove(&handle);
        if object.token {
            self.backed_object_references.remove(&object.unique_id);
        }
        if object.token {
            self.refresh_slot_token_objects(slot, self.slot_id)?;
        } else {
            self.remove_object_handle(handle);
        }
        Ok(true)
    }

    pub(crate) fn replace_backed_object<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        handle: CK_OBJECT_HANDLE,
        previous: &TokenObject,
        mut replacement: TokenObject,
    ) -> Result<bool, Error> {
        let Some(previous_reference) =
            self.backed_object_handles
                .get(&handle)
                .cloned()
                .or_else(|| {
                    self.backed_object_references
                        .get(&previous.unique_id)
                        .cloned()
                })
        else {
            return Ok(false);
        };
        replacement.unique_id = previous.unique_id.clone();
        let replacement_reference = if replacement.token {
            put_backed_object(self.token_storage_provider(slot), &replacement)?
        } else {
            let creator = previous.creator_session.ok_or(CKR_DEVICE_ERROR)?;
            put_backed_object(&self.get_session_context(creator)?.storage, &replacement)?
        };
        let shared = self.backed_reference_is_shared(handle, &previous_reference, previous);
        if !shared {
            let result = if replacement.token {
                self.token_storage_provider(slot)
                    .finish_replacement(&previous_reference, &replacement_reference)
            } else {
                let creator = previous.creator_session.ok_or(CKR_DEVICE_ERROR)?;
                self.get_session_context(creator)?
                    .storage
                    .finish_replacement(&previous_reference, &replacement_reference)
            };
            if let Err(error) = result {
                if replacement.token {
                    // Reload after both successful and failed rollback. An uncertain
                    // store must block stale handles and active key operations.
                    let _ = self.refresh_slot_token_objects(slot, self.slot_id);
                }
                return Err(crate::backed_object::storage_error(error));
            }
        }
        if replacement.token {
            self.backed_object_references.remove(&previous.unique_id);
            self.backed_object_references
                .insert(replacement.unique_id.clone(), replacement_reference.clone());
        } else {
            replacement.unique_id = previous.unique_id.clone();
        }
        self.backed_object_handles
            .insert(handle, replacement_reference);
        if replacement.token {
            self.refresh_slot_token_objects_with_rebindings(
                slot,
                self.slot_id,
                &[(handle, replacement.unique_id)],
            )?;
        } else {
            let creator = previous.creator_session.ok_or(CKR_DEVICE_ERROR)?;
            replacement.set_creator(creator, self.slot_id);
            self.memory_objects.insert(handle, replacement);
        }
        Ok(true)
    }

    fn require_slot_id(&self, slot_id: CK_SLOT_ID) -> Result<(), Error> {
        if slot_id == self.slot_id {
            Ok(())
        } else {
            Err(CKR_SLOT_ID_INVALID.into())
        }
    }

    pub(crate) fn get_slot<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> Result<&'a S, Error> {
        self.require_slot_id(slot_id)?;
        Ok(slot)
    }

    pub(crate) fn get_present_slot<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> Result<&'a S, Error> {
        let slot = self.get_slot(slot, slot_id)?;
        if slot.is_present() {
            Ok(slot)
        } else {
            Err(CKR_TOKEN_NOT_PRESENT.into())
        }
    }

    pub(crate) fn _get_slot_mut<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) -> Result<&'a mut S, Error> {
        self.require_slot_id(slot_id)?;
        Ok(slot)
    }

    pub(crate) fn get_session_<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        session_handle: CK_SESSION_HANDLE,
    ) -> Option<(&'a S, &'a (dyn BackendSession + 'a))> {
        let session = self.sessions.get(&session_handle)?;
        (session.backend().slotID() == self.slot_id).then_some((slot, session.backend()))
    }

    pub(crate) fn _get_session<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(&'a S, &'a (dyn BackendSession + 'a)), Error> {
        match self.get_session_(slot, session_handle) {
            Some(ctx) => Ok(ctx),
            None => Err(CKR_SESSION_HANDLE_INVALID.into()),
        }
    }

    pub(crate) fn get_session_context(
        &self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<&SessionContext, Error> {
        let session = self
            .sessions
            .get(&session_handle)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        if session.backend().slotID() != self.slot_id {
            return Err(CKR_SESSION_HANDLE_INVALID.into());
        }
        Ok(session)
    }

    pub(crate) fn get_session_context_mut(
        &mut self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<&mut SessionContext, Error> {
        let session = self
            .sessions
            .get_mut(&session_handle)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        if session.backend().slotID() != self.slot_id {
            return Err(CKR_SESSION_HANDLE_INVALID.into());
        }
        Ok(session)
    }

    pub(crate) fn session_details<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(CK_SLOT_ID, CK_FLAGS, bool), Error> {
        let session = self._get_session(slot, session_handle)?.1;
        let slot_id = session.slotID();
        Ok((
            slot_id,
            session.flags(),
            self.login_role(slot, slot_id) == Some(LoginRole::User),
        ))
    }

    pub(crate) fn login_role<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> Option<LoginRole> {
        (slot_id == self.slot_id && slot.login_is_active())
            .then_some(self.login_role)
            .flatten()
    }

    pub(crate) fn is_slot_logged_in<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> bool {
        self.login_role(slot, slot_id).is_some()
    }

    pub(crate) fn is_slot_user_logged_in<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> bool {
        self.login_role(slot, slot_id) == Some(LoginRole::User)
    }

    pub(crate) fn reconcile_login_state<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) {
        if self.login_role.is_some() && !self.is_slot_logged_in(slot, slot_id) {
            tracing::debug!(
                target: "pkcs11rs::auth",
                component = "pkcs11_context",
                slot_id,
                role = ?self.login_role,
                "backend reported that the recorded PKCS #11 login is no longer active"
            );
            slot.clear_lost_login();
            self.clear_login_state(slot_id, "backend login reconciliation");
        }
    }

    pub(crate) fn insert_object(
        &mut self,
        mut object: TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        let handle = self.handles.allocate_object()?;
        if object.unique_id.is_empty() {
            object.unique_id = handle.to_string();
        }
        self.memory_objects.insert(handle, object);
        Ok(handle)
    }

    pub(crate) fn resolve_object<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<TokenObject>, Error> {
        self.resolve_object_ref(slot, handle)
            .map(|object| object.map(Cow::into_owned))
    }

    pub(crate) fn resolve_object_ref<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<Cow<'a, TokenObject>>, Error> {
        if let Some(object) = self.memory_objects.get(&handle) {
            return Ok(Some(Cow::Borrowed(object)));
        }
        self.require_token_objects()?;
        let Some(locator) = self.token_object_handles.get(&handle) else {
            return Ok(None);
        };
        if let Some(object) = self.backed_token_objects.get(&locator.unique_id) {
            return Ok(Some(Cow::Borrowed(object)));
        }
        slot.token_object(self.slot_id, &locator.unique_id)
            .map(|object| object.map(Cow::Owned))
    }

    /// Find an object in an inventory already reconciled by refresh. Resolving
    /// a newly created native ID must not perform another hardware enumeration.
    pub(crate) fn find_token_object<S: Slot + ?Sized>(
        &self,
        slot: &S,
        mut matches: impl FnMut(&TokenObject) -> bool,
    ) -> Result<Option<(CK_OBJECT_HANDLE, TokenObject)>, Error> {
        self.require_token_objects()?;
        for handle in self.token_object_handles.keys() {
            if let Some(object) = self.resolve_object(slot, *handle)?
                && matches(&object)
            {
                return Ok(Some((*handle, object)));
            }
        }
        Ok(None)
    }

    pub(crate) fn is_native_token_object_handle(&self, handle: CK_OBJECT_HANDLE) -> bool {
        self.token_object_handles.contains_key(&handle)
            && !self.backed_object_handles.contains_key(&handle)
    }

    pub(crate) fn resolved_objects<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
    ) -> Result<Vec<(CK_OBJECT_HANDLE, TokenObject)>, Error> {
        self.require_token_objects()?;
        let mut objects = self
            .memory_objects
            .iter()
            .map(|(handle, object)| (*handle, object.clone()))
            .collect::<Vec<_>>();
        let mut token_objects = slot
            .token_objects(self.slot_id)?
            .into_iter()
            .filter(|object| object.token)
            .map(|object| (object.unique_id.clone(), object))
            .collect::<HashMap<_, _>>();
        token_objects.extend(self.backed_token_objects.clone());
        for (handle, locator) in &self.token_object_handles {
            if let Some(object) = token_objects.get(&locator.unique_id) {
                objects.push((*handle, object.clone()));
            }
        }
        Ok(objects)
    }

    pub(crate) fn remove_object_handle(&mut self, handle: CK_OBJECT_HANDLE) {
        self.backed_object_handles.remove(&handle);
        if let Some(object) = self.memory_objects.remove(&handle)
            && !object.token
        {
            self.backed_object_references.remove(&object.unique_id);
        }
        self.token_object_handles.remove(&handle);
        for session in self.sessions.values_mut() {
            if let Some(operation) = &mut session.find_operation {
                let already_returned = operation.next.min(operation.objects.len());
                let removed_before_cursor = operation.objects[..already_returned]
                    .iter()
                    .filter(|&&candidate| candidate == handle)
                    .count();
                operation.objects.retain(|&candidate| candidate != handle);
                operation.next -= removed_before_cursor;
            }
        }
    }

    pub(crate) fn reconcile_slot_token_objects(
        &mut self,
        slot_id: CK_SLOT_ID,
        objects: Vec<TokenObject>,
    ) -> Result<(), Error> {
        self.reconcile_slot_token_objects_with_rebindings(slot_id, objects, &[])
    }

    pub(crate) fn reconcile_slot_token_objects_with_rebindings(
        &mut self,
        slot_id: CK_SLOT_ID,
        objects: Vec<TokenObject>,
        rebindings: &[(CK_OBJECT_HANDLE, String)],
    ) -> Result<(), Error> {
        self.require_slot_id(slot_id)?;
        let mut objects_by_id = HashMap::new();
        for object in objects.into_iter().filter(|object| object.token) {
            if object.unique_id.is_empty()
                || objects_by_id
                    .insert(object.unique_id.clone(), object)
                    .is_some()
            {
                return Err(CKR_DEVICE_ERROR.into());
            }
        }

        let rebound_handles = rebindings
            .iter()
            .map(|(handle, _)| *handle)
            .collect::<HashSet<_>>();
        let rebound_ids = rebindings
            .iter()
            .map(|(_, unique_id)| unique_id.as_str())
            .collect::<HashSet<_>>();
        for (handle, unique_id) in rebindings {
            if !self.token_object_handles.contains_key(handle) {
                return Err(CKR_OBJECT_HANDLE_INVALID.into());
            }
            if !objects_by_id.contains_key(unique_id) {
                return Err(CKR_DEVICE_ERROR.into());
            }
        }
        let conflicts = self
            .token_object_handles
            .iter()
            .filter_map(|(handle, locator)| {
                (rebound_ids.contains(locator.unique_id.as_str())
                    && !rebound_handles.contains(handle))
                .then_some(*handle)
            })
            .collect::<Vec<_>>();
        for handle in conflicts {
            self.remove_object_handle(handle);
        }
        for (handle, unique_id) in rebindings {
            self.token_object_handles
                .get_mut(handle)
                .ok_or(CKR_OBJECT_HANDLE_INVALID)?
                .unique_id = unique_id.clone();
        }

        let removed = self
            .token_object_handles
            .iter()
            .filter_map(|(handle, locator)| {
                (!objects_by_id.contains_key(&locator.unique_id)).then_some(*handle)
            })
            .collect::<Vec<_>>();
        for handle in removed {
            self.remove_object_handle(handle);
        }
        let existing = self
            .token_object_handles
            .values()
            .map(|locator| locator.unique_id.clone())
            .collect::<HashSet<_>>();
        let mut new_unique_ids = objects_by_id
            .keys()
            .filter(|unique_id| !existing.contains(*unique_id))
            .cloned()
            .collect::<Vec<_>>();
        new_unique_ids.sort();
        for unique_id in new_unique_ids {
            self.token_object_handles.insert(
                self.handles.allocate_object()?,
                TokenObjectLocator { unique_id },
            );
        }
        Ok(())
    }

    pub(crate) fn refresh_slot_token_objects<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) -> Result<(), Error> {
        self.refresh_slot_token_objects_with_rebindings(slot, slot_id, &[])
    }

    pub(crate) fn refresh_slot_token_objects_with_rebindings<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
        rebindings: &[(CK_OBJECT_HANDLE, String)],
    ) -> Result<(), Error> {
        self.require_slot_id(slot_id)?;
        let result = (|| {
            let mut objects = slot.refresh_token_objects(slot_id)?;
            let stored = self.stored_token_objects(slot)?;
            objects.extend(stored.iter().map(|(_, object)| object.clone()));
            self.reconcile_slot_token_objects_with_rebindings(slot_id, objects, rebindings)?;
            self.record_backed_objects(&stored);
            Ok(())
        })();
        self.finish_token_object_refresh(result)
    }

    pub(crate) fn require_token_objects(&self) -> Result<(), Error> {
        match self.token_objects_error {
            Some(rv) => Err(rv.into()),
            None => Ok(()),
        }
    }

    pub(super) fn finish_token_object_refresh(
        &mut self,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        match result {
            Ok(()) => {
                self.token_objects_error = None;
                Ok(())
            }
            Err(error) => {
                let original_rv = CK_RV::from(error);
                // These describe stored data or discovery authorization, not caller
                // input. Object/search APIs do not admit these internal return codes.
                let rv = if original_rv == CKR_DATA_INVALID as CK_RV
                    || original_rv == CKR_FUNCTION_REJECTED as CK_RV
                {
                    CKR_DEVICE_ERROR as CK_RV
                } else {
                    original_rv
                };
                if self.token_objects_error != Some(rv) {
                    tracing::warn!(
                        target: "pkcs11rs::storage",
                        slot_id = self.slot_id,
                        original_error = original_rv,
                        returned_error = rv,
                        "Token object loading failed; device remains visible, object access is blocked and active key operations are canceled"
                    );
                }
                self.token_objects_error = Some(rv);
                for session in self.sessions.values_mut() {
                    session.find_operation = None;
                    session.encrypt_operation = None;
                    session.decrypt_operation = None;
                    session.sign_operation = None;
                    session.verify_operation = None;
                }
                Err(rv.into())
            }
        }
    }

    pub(crate) fn init_token<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        so_pin: &[u8],
        label: [CK_UTF8CHAR; 32],
    ) -> Result<(), Error> {
        if !self.sessions.is_empty() {
            return Err(CKR_SESSION_EXISTS.into());
        }
        slot.init_token(so_pin, label)?;
        self.set_login_role_state(self.slot_id, None, "token initialized");
        self.refresh_slot_token_objects(slot, self.slot_id)
    }

    #[cfg(test)]
    pub(crate) fn set_token_storage_provider<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        provider: Box<dyn StorageProvider>,
    ) -> Result<(), Error> {
        if slot.native_storage_provider().is_some() {
            return Err(CKR_ACTION_PROHIBITED.into());
        }
        slot.set_public_certificate_storage_enabled(provider.supports_mutation());
        self.token_storage = provider;
        self.refresh_slot_token_objects(slot, self.slot_id)
    }

    pub(crate) fn insert_session_objects<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(), Error> {
        self.require_slot_id(slot_id)?;
        let objects = slot.session_objects(slot_id)?;
        for mut object in objects.into_iter().filter(|object| !object.token) {
            if !object.unique_id.is_empty()
                && self
                    .memory_objects
                    .values()
                    .any(|existing| !existing.token && existing.unique_id == object.unique_id)
            {
                continue;
            }
            object.set_creator(session_handle, slot_id);
            self.insert_object(object)?;
        }
        Ok(())
    }

    pub(crate) fn set_login_role_state(
        &mut self,
        slot_id: CK_SLOT_ID,
        role: Option<LoginRole>,
        reason: &'static str,
    ) {
        if self.login_role != role {
            tracing::debug!(
                target: "pkcs11rs::auth",
                component = "pkcs11_context",
                slot_id,
                reason,
                old_role = ?self.login_role,
                new_role = ?role,
                "PKCS #11 token-wide authentication state changed"
            );
        }
        self.login_role = role;
    }

    pub(crate) fn clear_login_state(&mut self, slot_id: CK_SLOT_ID, reason: &'static str) {
        if self.require_slot_id(slot_id).is_err() {
            return;
        }
        self.set_login_role_state(slot_id, None, reason);
        for session in self.sessions.values_mut() {
            session.clear_operations();
        }
        self.memory_objects
            .retain(|_, object| object.token || !object.private);
    }

    pub(crate) fn logout_slot<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) -> Result<(), Error> {
        let role = self
            .login_role(slot, slot_id)
            .ok_or(CKR_USER_NOT_LOGGED_IN)?;
        self._get_slot_mut(slot, slot_id)?.logout_role(role)?;
        self.get_slot(slot, slot_id)?.set_login_role(None)?;
        self.clear_login_state(slot_id, "C_Logout completed");
        if self
            .get_slot(slot, slot_id)?
            .refresh_token_objects_after_logout()
        {
            self.refresh_slot_token_objects(slot, slot_id)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn close_slot_state<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
        remove_token_objects: bool,
    ) {
        if self.require_slot_id(slot_id).is_err() {
            return;
        }
        self.set_login_role_state(slot_id, None, "slot state closed");
        slot.clear_session();
        self.sessions.clear();
        self.memory_objects
            .retain(|_, object| !remove_token_objects && object.token);
        if remove_token_objects {
            let handles = self
                .token_object_handles
                .keys()
                .copied()
                .collect::<Vec<_>>();
            for handle in handles {
                self.remove_object_handle(handle);
            }
        }
    }
}
