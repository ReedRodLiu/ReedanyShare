//! Transport-neutral, no-delete bidirectional synchronization engine.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::{CoreError, CoreResult};
use crate::state::{
    validate_endpoint_identity, validate_relative_path, RemoteWriteIntents, SyncState,
    SyncStateCycle,
};
use crate::versioned::{fold_path, is_conflict_path, sha256_bytes, SyncEndpoint};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncCycleResult {
    pub uploaded: Vec<String>,
    pub downloaded: Vec<String>,
    pub new_conflicts: Vec<String>,
    pub frozen_conflicts: Vec<String>,
    pub resolved_conflicts: Vec<String>,
    pub unchanged: Vec<String>,
}

pub struct SyncEngine<L: SyncEndpoint, R: SyncEndpoint> {
    pub local: L,
    pub remote: R,
    pub state: SyncState,
    local_identity: String,
    remote_identity: String,
    remote_intents: RemoteWriteIntents,
    confirmed_remote_writes: BTreeMap<String, (String, String)>,
}

impl<L: SyncEndpoint, R: SyncEndpoint> SyncEngine<L, R> {
    pub fn new(local: L, remote: R, state: SyncState) -> CoreResult<Self> {
        let local_identity = validate_endpoint_identity(local.identity())?;
        let remote_identity = validate_endpoint_identity(remote.identity())?;
        if local_identity == remote_identity {
            return Err(CoreError::value(
                "local and remote endpoint identities must differ",
            ));
        }
        if let Some(root) = local.root() {
            let state_path = normalize_lexical(state.database_path());
            let root_path = normalize_lexical(root);
            if state_path == root_path || state_path.starts_with(&root_path) {
                return Err(CoreError::value(
                    "sync state database must be outside the local sync root",
                ));
            }
        }
        let remote_intents = RemoteWriteIntents::new(&state, &local_identity, &remote_identity)?;
        Ok(Self {
            local,
            remote,
            state,
            local_identity,
            remote_identity,
            remote_intents,
            confirmed_remote_writes: BTreeMap::new(),
        })
    }

    pub fn sync_once(&mut self) -> CoreResult<SyncCycleResult> {
        self.confirmed_remote_writes.clear();
        let mut uploaded = Vec::new();
        let mut downloaded = Vec::new();
        let mut new_conflicts = Vec::new();
        let mut frozen_conflicts = Vec::new();
        let mut resolved_conflicts = Vec::new();
        let mut unchanged = Vec::new();

        let local_identity = self.local_identity.clone();
        let remote_identity = self.remote_identity.clone();
        let mut confirmed = BTreeMap::new();
        {
            let this = &mut *self;
            this.state.cycle(&local_identity, &remote_identity, |journal| {
                let local_hashes = Self::snapshot(&this.local)?;
                let remote_hashes = Self::snapshot(&this.remote)?;
                let mut reconciled: BTreeSet<String> = BTreeSet::new();
                for (path, intent) in this.remote_intents.pending()? {
                    let desired = intent.desired_sha256;
                    if remote_hashes.get(&path) != Some(&desired) {
                        return Err(CoreError::named(
                            "UnresolvedRemoteWriteError",
                            "unresolved remote write requires investigation",
                        ));
                    }
                    Self::assert_hash(&this.remote, &path, &desired)?;
                    journal.set_baseline(&path, &desired)?;
                    confirmed.insert(path.clone(), (intent.intent_id, desired));
                    reconciled.insert(path);
                }

                let all_paths: BTreeSet<String> = local_hashes
                    .keys()
                    .chain(remote_hashes.keys())
                    .cloned()
                    .collect();
                let mut folded_paths: HashMap<String, String> = HashMap::new();
                for path in &all_paths {
                    let folded = fold_path(path);
                    if let Some(prior) = folded_paths.get(&folded) {
                        if prior != path {
                            return Err(CoreError::named(
                                "SyncError",
                                "endpoint paths collide case-insensitively across roots",
                            ));
                        }
                    }
                    folded_paths.insert(folded, path.clone());
                }

                for path in &all_paths {
                    if reconciled.contains(path) {
                        if local_hashes.get(path) == remote_hashes.get(path) {
                            unchanged.push(path.clone());
                        }
                        continue;
                    }
                    let local_hash = local_hashes.get(path).cloned();
                    let remote_hash = remote_hashes.get(path).cloned();
                    let active = journal.active_conflict(path)?;
                    if let Some(active) = active {
                        if let (Some(lh), Some(rh)) = (&local_hash, &remote_hash) {
                            if lh == rh {
                                Self::assert_hash(&this.local, path, lh)?;
                                Self::assert_hash(&this.remote, path, rh)?;
                                Self::ensure_existing_conflict_copy(
                                    &mut this.local,
                                    &mut this.remote,
                                    &active,
                                    Some(rh),
                                )?;
                                Self::assert_hash(&this.local, path, lh)?;
                                Self::assert_hash(&this.remote, path, rh)?;
                                if journal.resolve_conflict(path, lh)? {
                                    resolved_conflicts.push(path.clone());
                                } else {
                                    frozen_conflicts.push(path.clone());
                                }
                                continue;
                            }
                        }
                        if local_hash.is_none() && remote_hash.is_some() {
                            let rh = remote_hash.clone().expect("remote hash present");
                            Self::ensure_existing_conflict_copy(
                                &mut this.local,
                                &mut this.remote,
                                &active,
                                Some(&rh),
                            )?;
                            Self::copy_and_confirm(
                                &mut this.local,
                                &mut this.remote,
                                &this.remote_intents,
                                &mut confirmed,
                                path,
                                &rh,
                                None,
                                true,
                            )?;
                            downloaded.push(path.clone());
                            if journal.resolve_conflict(path, &rh)? {
                                resolved_conflicts.push(path.clone());
                            } else {
                                frozen_conflicts.push(path.clone());
                            }
                            continue;
                        }
                        if remote_hash.is_none() && local_hash.is_some() {
                            let lh = local_hash.clone().expect("local hash present");
                            Self::ensure_existing_conflict_copy(
                                &mut this.local,
                                &mut this.remote,
                                &active,
                                None,
                            )?;
                            Self::copy_and_confirm(
                                &mut this.local,
                                &mut this.remote,
                                &this.remote_intents,
                                &mut confirmed,
                                path,
                                &lh,
                                None,
                                false,
                            )?;
                            uploaded.push(path.clone());
                            if journal.resolve_conflict(path, &lh)? {
                                resolved_conflicts.push(path.clone());
                            } else {
                                frozen_conflicts.push(path.clone());
                            }
                            continue;
                        }
                        Self::ensure_existing_conflict_copy(
                            &mut this.local,
                            &mut this.remote,
                            &active,
                            remote_hash.as_deref(),
                        )?;
                        frozen_conflicts.push(path.clone());
                        continue;
                    }

                    let baseline = journal.baseline_for(path)?;
                    match (&local_hash, &remote_hash) {
                        (None, None) => unchanged.push(path.clone()),
                        (None, Some(rh)) => {
                            Self::copy_and_confirm(
                                &mut this.local,
                                &mut this.remote,
                                &this.remote_intents,
                                &mut confirmed,
                                path,
                                rh,
                                None,
                                true,
                            )?;
                            journal.set_baseline(path, rh)?;
                            downloaded.push(path.clone());
                        }
                        (Some(lh), None) => {
                            Self::copy_and_confirm(
                                &mut this.local,
                                &mut this.remote,
                                &this.remote_intents,
                                &mut confirmed,
                                path,
                                lh,
                                None,
                                false,
                            )?;
                            journal.set_baseline(path, lh)?;
                            uploaded.push(path.clone());
                        }
                        (Some(lh), Some(rh)) if lh == rh => {
                            Self::assert_hash(&this.local, path, lh)?;
                            Self::assert_hash(&this.remote, path, rh)?;
                            journal.set_baseline(path, lh)?;
                            unchanged.push(path.clone());
                        }
                        (Some(lh), Some(rh)) => match baseline.as_deref() {
                            None => {
                                Self::create_conflict(
                                    &mut this.local,
                                    &mut this.remote,
                                    journal,
                                    path,
                                    None,
                                    lh,
                                    rh,
                                )?;
                                new_conflicts.push(path.clone());
                            }
                            Some(base) => {
                                let local_changed = lh != base;
                                let remote_changed = rh != base;
                                if local_changed && remote_changed {
                                    Self::create_conflict(
                                        &mut this.local,
                                        &mut this.remote,
                                        journal,
                                        path,
                                        Some(base),
                                        lh,
                                        rh,
                                    )?;
                                    new_conflicts.push(path.clone());
                                } else if local_changed {
                                    Self::copy_and_confirm(
                                        &mut this.local,
                                        &mut this.remote,
                                        &this.remote_intents,
                                        &mut confirmed,
                                        path,
                                        lh,
                                        Some(rh),
                                        false,
                                    )?;
                                    journal.set_baseline(path, lh)?;
                                    uploaded.push(path.clone());
                                } else if remote_changed {
                                    Self::copy_and_confirm(
                                        &mut this.local,
                                        &mut this.remote,
                                        &this.remote_intents,
                                        &mut confirmed,
                                        path,
                                        rh,
                                        Some(lh),
                                        true,
                                    )?;
                                    journal.set_baseline(path, rh)?;
                                    downloaded.push(path.clone());
                                } else {
                                    return Err(CoreError::named(
                                        "SyncError",
                                        "divergent endpoint state is inconsistent with its baseline",
                                    ));
                                }
                            }
                        },
                    }
                }
                Ok(())
            })?;
        }
        self.confirmed_remote_writes = confirmed;
        self.remote_intents
            .clear_confirmed(&self.confirmed_remote_writes)?;
        Ok(SyncCycleResult {
            uploaded,
            downloaded,
            new_conflicts,
            frozen_conflicts,
            resolved_conflicts,
            unchanged,
        })
    }

    fn snapshot(endpoint: &impl SyncEndpoint) -> CoreResult<HashMap<String, String>> {
        let paths = endpoint.list_files()?;
        let mut result = HashMap::new();
        let mut folded: HashMap<String, String> = HashMap::new();
        for raw in paths {
            let path = validate_relative_path(&raw)?;
            if is_conflict_path(&path)? {
                continue;
            }
            let key = fold_path(&path);
            if let Some(prior) = folded.get(&key) {
                if prior != &path {
                    return Err(CoreError::named(
                        "SyncError",
                        "endpoint contains paths that collide case-insensitively",
                    ));
                }
            }
            if result.contains_key(&path) {
                return Err(CoreError::named(
                    "SyncError",
                    "endpoint returned a duplicate file path",
                ));
            }
            let payload = endpoint.read_bytes(&path)?;
            result.insert(path.clone(), sha256_bytes(&payload));
            folded.insert(key, path);
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_and_confirm(
        local: &mut L,
        remote: &mut R,
        intents: &RemoteWriteIntents,
        confirmed: &mut BTreeMap<String, (String, String)>,
        path: &str,
        source_hash: &str,
        destination_hash: Option<&str>,
        destination_is_remote: bool,
    ) -> CoreResult<()> {
        Self::copy_between(
            local,
            remote,
            intents,
            confirmed,
            path,
            source_hash,
            destination_hash,
            destination_is_remote,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_between(
        local: &mut L,
        remote: &mut R,
        intents: &RemoteWriteIntents,
        confirmed: &mut BTreeMap<String, (String, String)>,
        path: &str,
        source_hash: &str,
        destination_hash: Option<&str>,
        destination_is_remote: bool,
    ) -> CoreResult<()> {
        // To keep endpoint type-checking simple, dispatch the actual copy with
        // explicit branches rather than trait objects (SyncEndpoint is generic).
        if destination_is_remote {
            let payload = remote.read_bytes(path)?;
            if sha256_bytes(&payload) != source_hash {
                return Err(CoreError::named(
                    "ConcurrentModificationError",
                    "source changed after its initial scan",
                ));
            }
            if Self::hash_if_present(local, path)? != destination_hash.map(str::to_string) {
                return Err(CoreError::named(
                    "ConcurrentModificationError",
                    "destination changed after its initial scan",
                ));
            }
            local.write_bytes(path, &payload, destination_hash)?;
            Self::assert_hash(remote, path, source_hash)?;
            Self::assert_hash(local, path, source_hash)?;
        } else {
            let payload = local.read_bytes(path)?;
            if sha256_bytes(&payload) != source_hash {
                return Err(CoreError::named(
                    "ConcurrentModificationError",
                    "source changed after its initial scan",
                ));
            }
            if Self::hash_if_present(remote, path)? != destination_hash.map(str::to_string) {
                return Err(CoreError::named(
                    "ConcurrentModificationError",
                    "destination changed after its initial scan",
                ));
            }
            let intent_id = intents.begin(path, source_hash, destination_hash)?;
            remote.write_bytes(path, &payload, destination_hash)?;
            Self::assert_hash(local, path, source_hash)?;
            Self::assert_hash(remote, path, source_hash)?;
            confirmed.insert(path.to_string(), (intent_id, source_hash.to_string()));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn create_conflict(
        local: &mut L,
        remote: &mut R,
        journal: &mut SyncStateCycle,
        path: &str,
        baseline: Option<&str>,
        local_hash: &str,
        remote_hash: &str,
    ) -> CoreResult<()> {
        Self::assert_hash(local, path, local_hash)?;
        Self::assert_hash(remote, path, remote_hash)?;
        let remote_bytes = remote.read_bytes(path)?;
        if sha256_bytes(&remote_bytes) != remote_hash {
            return Err(CoreError::named(
                "ConcurrentModificationError",
                "remote content changed before conflict preservation",
            ));
        }
        Self::assert_hash(local, path, local_hash)?;
        Self::assert_hash(remote, path, remote_hash)?;
        let digest = sha256_bytes(path.as_bytes());
        let conflict_path = format!(
            ".anyshare-sync-conflicts/{}/{}/{}.conflict",
            &digest[..2],
            digest,
            remote_hash
        );
        match local.read_bytes(&conflict_path) {
            Ok(current) => {
                if sha256_bytes(&current) != remote_hash {
                    return Err(CoreError::named(
                        "EndpointVerificationError",
                        "the deterministic conflict copy path contains different bytes",
                    ));
                }
            }
            Err(error) if error.python_name() == "FileNotFoundError" => {
                local.write_bytes(&conflict_path, &remote_bytes, None)?;
                let current = local.read_bytes(&conflict_path)?;
                if sha256_bytes(&current) != remote_hash {
                    return Err(CoreError::named(
                        "EndpointVerificationError",
                        "the deterministic conflict copy path contains different bytes",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        Self::assert_hash(local, path, local_hash)?;
        Self::assert_hash(remote, path, remote_hash)?;
        journal.record_conflict(path, baseline, local_hash, remote_hash, &conflict_path)?;
        Ok(())
    }

    fn ensure_existing_conflict_copy(
        local: &mut L,
        remote: &mut R,
        conflict: &crate::state::ConflictRow,
        current_remote_hash: Option<&str>,
    ) -> CoreResult<()> {
        let path = &conflict.conflict_copy_path;
        let expected_hash = &conflict.remote_sha256;
        let existing = match local.read_bytes(path) {
            Ok(bytes) => bytes,
            Err(error) if error.python_name() == "FileNotFoundError" => {
                if current_remote_hash != Some(expected_hash.as_str()) {
                    return Err(CoreError::named(
                        "EndpointVerificationError",
                        "the original conflict copy is missing and the remote snapshot changed",
                    ));
                }
                let payload = remote.read_bytes(&conflict.relative_path)?;
                if sha256_bytes(&payload) != *expected_hash {
                    return Err(CoreError::named(
                        "EndpointVerificationError",
                        "remote bytes no longer match the conflict snapshot",
                    ));
                }
                local.write_bytes(path, &payload, None)?;
                local.read_bytes(path)?
            }
            Err(error) => return Err(error),
        };
        if sha256_bytes(&existing) != *expected_hash {
            return Err(CoreError::named(
                "EndpointVerificationError",
                "the preserved conflict copy changed",
            ));
        }
        Ok(())
    }

    fn hash_if_present(endpoint: &impl SyncEndpoint, path: &str) -> CoreResult<Option<String>> {
        match endpoint.read_bytes(path) {
            Ok(bytes) => Ok(Some(sha256_bytes(&bytes))),
            Err(error) if error.python_name() == "FileNotFoundError" => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn assert_hash(endpoint: &impl SyncEndpoint, path: &str, expected: &str) -> CoreResult<()> {
        let current = match endpoint.read_bytes(path) {
            Ok(bytes) => bytes,
            Err(error) if error.python_name() == "FileNotFoundError" => {
                return Err(CoreError::named(
                    "ConcurrentModificationError",
                    "a file disappeared during synchronization",
                ))
            }
            Err(error) => return Err(error),
        };
        if sha256_bytes(&current) != expected {
            return Err(CoreError::named(
                "ConcurrentModificationError",
                "a file changed during synchronization",
            ));
        }
        Ok(())
    }
}

fn normalize_lexical(path: &std::path::Path) -> std::path::PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut out = std::path::PathBuf::new();
    for component in absolute.components() {
        use std::path::Component;
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
