//! HTTP proxy authentication helpers.

use std::collections::HashMap;
#[path = "auth/snapshot.rs"]
mod snapshot;
use std::sync::atomic as atomics;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use argon2::password_hash::{
    Output, ParamsString, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::{Algorithm, Argon2};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::account::rules::{account_still_authorized, next_revocation_epoch};
use crate::account::{AccountKey, AccountPolicy, AccountPolicyInput, validate_account_id};
use crate::config::{AuthSection, BasicUser};
use crate::crypto::{HmacSha256Key, rand_bytes};

const MAX_AUTHORIZATION_LEN: usize = 8 * 1024;
const SUCCESS_CACHE_TTL: Duration = Duration::from_secs(300);
// The server admits at most 256 cold requests process-wide. Keep an explicit
// local bound too, including callers outside the server scheduler.
const MAX_IN_FLIGHT_PASSWORDS: usize = 256;

/// Maximum number of independently revocable credentials on one listener.
pub const MAX_BASIC_USERS_PER_LISTENER: usize = 4096;

/// An immutable set of Basic credentials for one listener.
pub(crate) struct BasicAuthenticator {
    users: HashMap<Vec<u8>, Arc<BasicCredential>>,
}

/// Snapshot of one Basic-auth user's identity and effective governance policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicAccount {
    pub listener_index: usize,
    pub username: String,
    pub account_id: Option<String>,
    pub hash_fingerprint: [u8; 32],
    pub policy: AccountPolicy,
    pub(crate) revocation_epoch: u64,
}

impl BasicAccount {
    #[inline]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    fn matches_binding(&self, other: &Self) -> bool {
        self.listener_index == other.listener_index
            && self.account_id == other.account_id
            && self.hash_fingerprint == other.hash_fingerprint
    }

    fn matches_binding_and_policy(&self, other: &Self) -> bool {
        self.matches_binding(other) && self.policy == other.policy
    }

    pub(crate) fn account_key(&self) -> AccountKey {
        match &self.account_id {
            Some(account_id) => AccountKey::SharedBasic {
                account_id: account_id.clone(),
            },
            None => AccountKey::Basic {
                listener_index: self.listener_index,
                username: self.username.clone(),
            },
        }
    }
}

/// One selected credential. A request keeps this snapshot while Argon2 runs,
/// so a concurrent SIGHUP cannot pair its password with a different hash.
pub(crate) struct BasicCredential {
    account: Arc<BasicAccount>,
    version: Option<u32>,
    params: ParamsString,
    salt: Option<SaltString>,
    password_hash: Option<Output>,
    cache_key: HmacSha256Key,
    cached: CachedSuccess,
    verification: Mutex<VerificationState>,
}

/// Lock-free single-slot snapshot of the latest successful password digest.
///
/// Writers update under [`BasicCredential::verification`] using an odd/even
/// generation sequence; readers verify both sequence parity and stability
/// around an acquire fence, falling back to the mutex if a write is in flight.
struct CachedSuccess {
    epoch: Instant,
    snapshot: snapshot::Snapshot<4>,
}

impl CachedSuccess {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            snapshot: snapshot::Snapshot::new(),
        }
    }
}

#[derive(Default)]
struct VerificationState {
    success: Option<([u8; 32], Instant)>,
    in_flight: HashMap<[u8; 32], Weak<PasswordFlight>>,
}

struct PasswordFlight {
    result: tokio::sync::watch::Sender<FlightResult>,
}

#[derive(Clone, Copy)]
enum FlightResult {
    Pending,
    Complete(bool),
    Abandoned,
}

pub(crate) enum PasswordVerification {
    Cached,
    Leader(PasswordLeader),
    Follower(PasswordWaiter),
}

pub(crate) struct PasswordLeader {
    credential: Arc<BasicCredential>,
    digest: [u8; 32],
    flight: Arc<PasswordFlight>,
    completed: bool,
}

pub(crate) struct PasswordWaiter {
    // Keep the registration alive until all followers consume its result.
    _flight: Arc<PasswordFlight>,
    result: tokio::sync::watch::Receiver<FlightResult>,
}

impl PasswordWaiter {
    /// None asks the caller to elect another leader after cancellation.
    pub(crate) async fn wait(mut self) -> Option<bool> {
        loop {
            match *self.result.borrow_and_update() {
                FlightResult::Complete(result) => return Some(result),
                FlightResult::Abandoned => return None,
                FlightResult::Pending => {}
            }
            if self.result.changed().await.is_err() {
                return None;
            }
        }
    }
}

impl PasswordLeader {
    pub(crate) fn verify(mut self, password: &[u8]) -> bool {
        let authorized = self.credential.verify(password);
        self.completed = true;
        self.flight
            .result
            .send_replace(FlightResult::Complete(authorized));
        authorized
    }
}

impl Drop for PasswordLeader {
    fn drop(&mut self) {
        // Remove only this registration: a later leader must never be erased.
        let mut state = self
            .credential
            .verification
            .lock()
            .expect("auth cache poisoned");
        if state
            .in_flight
            .get(&self.digest)
            .is_some_and(|flight| Weak::ptr_eq(flight, &Arc::downgrade(&self.flight)))
        {
            state.in_flight.remove(&self.digest);
        }
        if !self.completed {
            self.flight.result.send_replace(FlightResult::Abandoned);
        }
    }
}

/// Reloadable authentication state shared by every shard and established
/// HTTP/2 connection of one listener.
pub(crate) struct SharedBasicAuthenticator {
    current: RwLock<Arc<BasicAuthenticator>>,
    generation: atomics::AtomicU64,
    changes: tokio::sync::watch::Sender<()>,
}

/// Reject a username the Basic scheme cannot carry.
///
/// RFC 7617 joins the username and password with a colon before base64, so a
/// colon inside the username makes the pair ambiguous. Shared with
/// Configuration-editing commands also use this check before changing a file,
/// so an operator sees the error before any Argon2 work or write is attempted.
pub fn check_username(username: &str) -> anyhow::Result<()> {
    if username.is_empty() {
        bail!("auth.username must not be empty when authentication is enabled");
    }
    if username.contains(':') || username.chars().any(char::is_control) {
        bail!("auth.username must not contain ':' or control characters");
    }
    Ok(())
}

impl BasicAuthenticator {
    #[allow(dead_code)]
    pub(crate) fn new(username: &str, password_hash: &str) -> anyhow::Result<Self> {
        let user = BasicUser {
            username: username.to_owned(),
            password_hash: password_hash.to_owned(),
            ..BasicUser::default()
        };
        Self::from_entries(0, [user])
    }

    /// Build the effective credential set from either the legacy scalar pair
    /// or repeated multi-user tables. Mixing the spellings is rejected so it
    /// is always clear which credentials are active.
    pub(crate) fn from_section(auth: &AuthSection) -> anyhow::Result<Self> {
        Self::from_section_for_listener(auth, 0)
    }

    pub(crate) fn from_section_for_listener(
        auth: &AuthSection,
        listener_index: usize,
    ) -> anyhow::Result<Self> {
        if !auth.users.is_empty() && (!auth.username.is_empty() || !auth.password_hash.is_empty()) {
            bail!(
                "auth.username/auth.password_hash cannot be combined with \
                 [[listeners.auth.users]]"
            );
        }

        Self::from_entries(listener_index, auth.effective_basic_user_entries())
    }

    fn from_entries(
        listener_index: usize,
        entries: impl IntoIterator<Item = BasicUser>,
    ) -> anyhow::Result<Self> {
        let mut users = HashMap::new();
        for (index, user) in entries.into_iter().enumerate() {
            if index >= MAX_BASIC_USERS_PER_LISTENER {
                bail!(
                    "a Basic listener may configure at most {MAX_BASIC_USERS_PER_LISTENER} users"
                );
            }
            check_username(&user.username)
                .with_context(|| format!("invalid Basic user {:?}", user.username))?;
            let parsed = PasswordHash::new(&user.password_hash).with_context(|| {
                format!(
                    "Basic user {:?} password_hash is not a valid PHC password hash",
                    user.username
                )
            })?;
            if parsed.algorithm.as_str() != "argon2id" {
                bail!(
                    "Basic user {:?} password_hash must use Argon2id",
                    user.username
                );
            }
            if let Some(account_id) = user.account_id.as_deref() {
                validate_account_id(account_id)
                    .with_context(|| format!("Basic user {:?}", user.username))?;
            }
            let policy = AccountPolicy::from_input(AccountPolicyInput {
                enabled: user.enabled,
                allow_tcp: user.allow_tcp,
                allow_udp: user.allow_udp,
                allow_ip: user.allow_ip,
                max_tunnels: user.max_tunnels,
                tcp_targets: user.tcp_targets.as_ref(),
                udp_targets: user.udp_targets.as_ref(),
                ip_targets: user.ip_targets.as_ref(),
            })
            .with_context(|| format!("Basic user {:?}", user.username))?;
            let hash_fingerprint = boring::sha::sha256(user.password_hash.as_bytes());
            let account = Arc::new(BasicAccount {
                listener_index,
                username: user.username,
                account_id: user.account_id,
                hash_fingerprint,
                policy,
                revocation_epoch: 0,
            });

            let cache_key = HmacSha256Key::generate()
                .map_err(|_| anyhow::anyhow!("failed to generate authentication cache key"))?;
            let key_bytes = account.username.as_bytes().to_vec();
            let username_for_error = account.username.clone();
            let credential = Arc::new(BasicCredential {
                account,
                version: parsed.version,
                params: parsed.params,
                salt: parsed
                    .salt
                    .map(|salt| SaltString::from_b64(salt.as_str()))
                    .transpose()?,
                password_hash: parsed.hash,
                cache_key,
                cached: CachedSuccess::new(),
                verification: Mutex::new(VerificationState::default()),
            });
            if users.insert(key_bytes, credential).is_some() {
                bail!("duplicate Basic username {username_for_error:?}");
            }
        }
        if users.is_empty() {
            bail!("a Basic listener must configure at least one user");
        }
        Ok(Self { users })
    }

    pub(crate) fn still_authorizes(&self, account: &BasicAccount) -> bool {
        self.users
            .get(account.username.as_bytes())
            .is_some_and(|current| {
                let current = &current.account;
                account_still_authorized(
                    current.policy.enabled,
                    current.matches_binding(account),
                    current.policy == account.policy,
                    account.revocation_epoch,
                    current.revocation_epoch,
                )
            })
    }

    fn rebind_epochs(&mut self, previous: &Self, reload_epoch: u64) {
        for (username, cred_arc) in &mut self.users {
            let credential =
                Arc::get_mut(cred_arc).expect("fresh BasicCredential snapshot is uniquely owned");
            let incoming = Arc::make_mut(&mut credential.account);
            let prev = previous.users.get(username).map(|c| c.account.as_ref());
            let unchanged = prev.is_some_and(|prev| prev.matches_binding_and_policy(incoming));
            incoming.revocation_epoch = next_revocation_epoch(
                prev.map(BasicAccount::revocation_epoch),
                prev.is_some_and(|prev| prev.policy.enabled),
                incoming.policy.enabled,
                unchanged,
                reload_epoch,
            );
        }
    }

    /// Validate a complete Basic credential field value, end to end.
    ///
    /// Only for tests: the request path must use [`precheck`](Self::precheck)
    /// plus [`BasicCredential::verify`] so the deliberately slow password hash
    /// stays off the event loop.
    #[cfg(test)]
    pub(crate) fn authenticate(&self, value: Option<&[u8]>) -> bool {
        match self.precheck(value) {
            AuthPrecheck::Authenticated(_) => true,
            AuthPrecheck::Rejected => false,
            AuthPrecheck::NeedsVerify {
                credential,
                password,
            } => credential.verify(&password),
        }
    }

    /// Run every cheap check, stopping before the password hash.
    ///
    /// Everything here is microseconds — parsing, base64, and one credential
    /// lookup — so a malformed or unknown-user request is rejected without
    /// ever paying for Argon2.
    pub(crate) fn precheck(&self, value: Option<&[u8]>) -> AuthPrecheck {
        let Some(value) = value else {
            return AuthPrecheck::Rejected;
        };
        if value.len() > MAX_AUTHORIZATION_LEN {
            return AuthPrecheck::Rejected;
        }

        let Some(separator) = value.iter().position(|byte| byte.is_ascii_whitespace()) else {
            return AuthPrecheck::Rejected;
        };
        let (scheme, credentials) = value.split_at(separator);
        if !scheme.eq_ignore_ascii_case(b"basic") {
            return AuthPrecheck::Rejected;
        }

        let credentials = trim_ascii_whitespace(credentials);
        if credentials.is_empty() || credentials.iter().any(|byte| byte.is_ascii_whitespace()) {
            return AuthPrecheck::Rejected;
        }

        let decoded_len = base64::decoded_len_estimate(credentials.len());
        if decoded_len <= 64 {
            let mut output = Zeroizing::new([0_u8; 64]);
            self.precheck_decoded(credentials, &mut output[..])
        } else if decoded_len <= 256 {
            let mut output = Zeroizing::new([0_u8; 256]);
            self.precheck_decoded(credentials, &mut output[..])
        } else {
            let mut output = Zeroizing::new(vec![0; decoded_len]);
            self.precheck_decoded(credentials, &mut output)
        }
    }

    fn precheck_decoded(&self, credentials: &[u8], output: &mut [u8]) -> AuthPrecheck {
        let len = match STANDARD.decode_slice(credentials, output) {
            Ok(len) => len,
            Err(_) => return AuthPrecheck::Rejected,
        };
        let decoded = &output[..len];
        let Some(colon) = decoded.iter().position(|byte| *byte == b':') else {
            return AuthPrecheck::Rejected;
        };
        let (username, password_with_colon) = decoded.split_at(colon);
        let password = &password_with_colon[1..];

        let Some(credential) = self.users.get(username) else {
            return AuthPrecheck::Rejected;
        };
        if !credential.account.policy.enabled {
            return AuthPrecheck::Rejected;
        }

        if credential.cached(password) {
            return AuthPrecheck::Authenticated(Arc::clone(&credential.account));
        }

        AuthPrecheck::NeedsVerify {
            credential: Arc::clone(credential),
            password: Zeroizing::new(password.to_vec()),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.users.len()
    }
}

impl BasicCredential {
    pub(crate) fn account(&self) -> Arc<BasicAccount> {
        Arc::clone(&self.account)
    }

    fn cached(&self, password: &[u8]) -> bool {
        let (exp_ms, words) = match self.cached.snapshot.read() {
            snapshot::Read::Empty => return false,
            snapshot::Read::Contended => return self.cached_slow(password),
            snapshot::Read::Ready(expiry, words) => (expiry, words),
        };
        let mut tag = [0; 32];
        for (chunk, word) in tag.chunks_exact_mut(8).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let now_ms = self
            .cached
            .epoch
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        now_ms < exp_ms && self.cache_key.verify(password, &tag)
    }

    fn cached_slow(&self, password: &[u8]) -> bool {
        let success = self
            .verification
            .lock()
            .expect("auth cache poisoned")
            .success;
        success.is_some_and(|(digest, expires)| {
            Instant::now() < expires && self.cache_key.verify(password, &digest)
        })
    }

    fn record_success(&self, digest: [u8; 32], expires: Instant, state: &mut VerificationState) {
        state.success = Some((digest, expires));
        let exp_ms = expires
            .saturating_duration_since(self.cached.epoch)
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let words = std::array::from_fn(|i| {
            u64::from_le_bytes(
                digest[i * 8..i * 8 + 8]
                    .try_into()
                    .expect("8-byte HMAC slice"),
            )
        });
        self.cached.snapshot.publish(exp_ms, Some(words));
    }

    #[cfg(test)]
    fn expire_cache(&self) {
        let mut state = self.verification.lock().expect("auth cache poisoned");
        let now = Instant::now();
        if let Some((_, expires)) = state.success.as_mut() {
            *expires = now;
        }
        self.cached.snapshot.publish(0, None);
    }

    /// Join identical work before taking a CPU permit or blocking-pool thread.
    /// Only successful results persist; every new wrong-password attempt still
    /// passes through bounded expensive verification.
    pub(crate) fn begin_verification(self: &Arc<Self>, password: &[u8]) -> PasswordVerification {
        let digest = self.cache_key.sign(password);
        let mut state = self.verification.lock().expect("auth cache poisoned");
        if state.success.as_ref().is_some_and(|(tag, expires)| {
            Instant::now() < *expires && boring::memcmp::eq(&digest, tag)
        }) {
            return PasswordVerification::Cached;
        }
        state
            .in_flight
            .retain(|_, flight| flight.strong_count() > 0);
        if let Some(flight) = state.in_flight.get(&digest).and_then(Weak::upgrade) {
            let result = flight.result.subscribe();
            return PasswordVerification::Follower(PasswordWaiter {
                _flight: flight,
                result,
            });
        }
        let (result, _) = tokio::sync::watch::channel(FlightResult::Pending);
        let flight = Arc::new(PasswordFlight { result });
        if state.in_flight.len() < MAX_IN_FLIGHT_PASSWORDS {
            state.in_flight.insert(digest, Arc::downgrade(&flight));
        }
        PasswordVerification::Leader(PasswordLeader {
            credential: Arc::clone(self),
            digest,
            flight,
            completed: false,
        })
    }

    /// Verify a prechecked password against the configured hash.
    ///
    /// Argon2id is memory-hard by design — tens of milliseconds and ~19 MiB
    /// per call — so this must not run on the event loop.
    pub(crate) fn verify(&self, password: &[u8]) -> bool {
        let parsed = PasswordHash {
            algorithm: Algorithm::Argon2id.ident(),
            version: self.version,
            params: self.params.clone(),
            salt: self.salt.as_ref().map(SaltString::as_salt),
            hash: self.password_hash,
        };
        let authorized = Argon2::default().verify_password(password, &parsed).is_ok();
        if authorized {
            let digest = self.cache_key.sign(password);
            let mut state = self.verification.lock().expect("auth cache poisoned");
            self.record_success(digest, Instant::now() + SUCCESS_CACHE_TTL, &mut state);
        }
        authorized
    }
}

impl SharedBasicAuthenticator {
    pub(crate) fn new(auth: BasicAuthenticator) -> Self {
        Self {
            current: RwLock::new(Arc::new(auth)),
            generation: atomics::AtomicU64::new(0),
            changes: tokio::sync::watch::channel(()).0,
        }
    }

    pub(crate) fn load(&self) -> Arc<BasicAuthenticator> {
        Arc::clone(&self.current.read().expect("Basic credential set poisoned"))
    }

    pub(crate) fn precheck(&self, value: Option<&[u8]>) -> AuthPrecheck {
        self.load().precheck(value)
    }

    pub(crate) fn still_authorizes(&self, account: &BasicAccount) -> bool {
        self.load().still_authorizes(account)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(atomics::Ordering::Acquire)
    }

    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changes.subscribe()
    }

    pub(crate) fn replace(&self, mut auth: BasicAuthenticator) -> usize {
        let count = auth.len();
        let mut current = self.current.write().expect("Basic credential set poisoned");
        let next_generation = self
            .generation
            .load(atomics::Ordering::Relaxed)
            .checked_add(1)
            .expect("Basic reload generation overflow");
        auth.rebind_epochs(&current, next_generation);
        *current = Arc::new(auth);
        self.generation
            .store(next_generation, atomics::Ordering::Release);
        drop(current);
        self.changes.send_replace(());
        count
    }
}

/// Result of the cheap half of authentication.
pub(crate) enum AuthPrecheck {
    /// The current credential snapshot has recently verified this password.
    Authenticated(Arc<BasicAccount>),
    /// Rejected without hashing.
    Rejected,
    /// Well formed and the username matches; the password still needs the
    /// slow verification.
    NeedsVerify {
        credential: Arc<BasicCredential>,
        password: Zeroizing<Vec<u8>>,
    },
}

/// Hash a password using Argon2id's current recommended defaults and a fresh
/// 128-bit salt. The returned PHC string is suitable for `auth.password_hash`.
pub fn hash_password(password: &[u8]) -> anyhow::Result<String> {
    if password.is_empty() {
        bail!("password must not be empty");
    }

    let mut salt_bytes = [0u8; 16];
    rand_bytes(&mut salt_bytes).map_err(|_| anyhow::anyhow!("failed to generate password salt"))?;
    let salt = SaltString::encode_b64(&salt_bytes).context("failed to encode password salt")?;

    Ok(Argon2::new(
        Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::default(),
    )
    .hash_password(password, &salt)
    .context("failed to hash password")?
    .to_string())
}

fn trim_ascii_whitespace(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;
    use crate::config::{AuthMode, BasicUser};

    const USERNAME: &str = "test-user";
    const PASSWORD: &str = "correct horse:battery staple";

    fn password_hash() -> &'static str {
        static HASH: OnceLock<String> = OnceLock::new();
        HASH.get_or_init(|| hash_password(PASSWORD.as_bytes()).unwrap())
    }

    fn authorization(username: &str, password: &str) -> Vec<u8> {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{username}:{password}"))
        )
        .into_bytes()
    }

    fn authenticate_shared(auth: &SharedBasicAuthenticator, value: &[u8]) -> bool {
        match auth.precheck(Some(value)) {
            AuthPrecheck::Authenticated(_) => true,
            AuthPrecheck::Rejected => false,
            AuthPrecheck::NeedsVerify {
                credential,
                password,
            } => credential.verify(&password),
        }
    }

    #[test]
    fn accepts_valid_basic_credentials() {
        let auth = BasicAuthenticator::new(USERNAME, password_hash()).unwrap();
        assert!(auth.authenticate(Some(&authorization(USERNAME, PASSWORD))));
    }

    #[test]
    fn successful_cache_checks_each_password_and_expires_without_sliding() {
        let auth = BasicAuthenticator::new(USERNAME, password_hash()).unwrap();
        let good = authorization(USERNAME, PASSWORD);
        assert!(auth.authenticate(Some(&good)));
        assert!(matches!(
            auth.precheck(Some(&good)),
            AuthPrecheck::Authenticated(_)
        ));
        assert!(matches!(auth.precheck(None), AuthPrecheck::Rejected));
        assert!(matches!(
            auth.precheck(Some(&authorization("unknown", PASSWORD))),
            AuthPrecheck::Rejected
        ));
        assert!(!auth.authenticate(Some(&authorization(USERNAME, "wrong"))));
        let credential = &auth.users[USERNAME.as_bytes()];
        credential.expire_cache();
        assert!(matches!(
            auth.precheck(Some(&good)),
            AuthPrecheck::NeedsVerify { .. }
        ));
        let other = BasicAuthenticator::new(USERNAME, password_hash()).unwrap();
        assert!(matches!(
            other.precheck(Some(&good)),
            AuthPrecheck::NeedsVerify { .. }
        ));
    }

    #[test]
    fn reload_discards_warm_cache_even_with_identical_phc_hash() {
        let shared = SharedBasicAuthenticator::new(
            BasicAuthenticator::new(USERNAME, password_hash()).unwrap(),
        );
        let good = authorization(USERNAME, PASSWORD);
        assert!(authenticate_shared(&shared, &good));
        assert!(matches!(
            shared.precheck(Some(&good)),
            AuthPrecheck::Authenticated(_)
        ));
        shared.replace(BasicAuthenticator::new(USERNAME, password_hash()).unwrap());
        assert!(matches!(
            shared.precheck(Some(&good)),
            AuthPrecheck::NeedsVerify { .. }
        ));
    }

    #[tokio::test]
    async fn identical_verifications_share_results_and_cancelled_leaders_can_be_replaced() {
        let auth = BasicAuthenticator::new(USERNAME, password_hash()).unwrap();
        let credential = &auth.users[USERNAME.as_bytes()];
        let PasswordVerification::Leader(leader) = credential.begin_verification(b"wrong") else {
            panic!("first call must lead");
        };
        let PasswordVerification::Follower(waiter) = credential.begin_verification(b"wrong") else {
            panic!("identical call must join");
        };
        let PasswordVerification::Leader(different) =
            credential.begin_verification(PASSWORD.as_bytes())
        else {
            panic!("different passwords must not share results");
        };
        assert!(!leader.verify(b"wrong"));
        assert_eq!(waiter.wait().await, Some(false));
        assert!(
            matches!(
                credential.begin_verification(b"wrong"),
                PasswordVerification::Leader(_)
            ),
            "failures are not cached"
        );
        let PasswordVerification::Follower(cancelled_waiter) =
            credential.begin_verification(PASSWORD.as_bytes())
        else {
            panic!("must join the live leader");
        };
        drop(different);
        assert_eq!(cancelled_waiter.wait().await, None);
        let PasswordVerification::Leader(replacement) =
            credential.begin_verification(PASSWORD.as_bytes())
        else {
            panic!("cancelled flight must be replaceable");
        };
        assert!(replacement.verify(PASSWORD.as_bytes()));
        assert!(matches!(
            credential.begin_verification(PASSWORD.as_bytes()),
            PasswordVerification::Cached
        ));
    }

    #[test]
    fn scheme_is_case_insensitive_and_password_may_contain_colon() {
        let auth = BasicAuthenticator::new(USERNAME, password_hash()).unwrap();
        let mut value = authorization(USERNAME, PASSWORD);
        value[..5].copy_from_slice(b"bAsIc");
        assert!(auth.authenticate(Some(&value)));
    }

    #[test]
    fn rejects_missing_malformed_and_wrong_credentials() {
        let auth = BasicAuthenticator::new(USERNAME, password_hash()).unwrap();
        assert!(!auth.authenticate(None));
        assert!(!auth.authenticate(Some(b"Bearer token")));
        assert!(!auth.authenticate(Some(b"Basic not-base64!")));
        assert!(!auth.authenticate(Some(&authorization("other", PASSWORD))));
        assert!(!auth.authenticate(Some(&authorization(USERNAME, "wrong"))));
    }

    #[test]
    fn rejects_invalid_configuration() {
        assert!(BasicAuthenticator::new("", password_hash()).is_err());
        assert!(BasicAuthenticator::new("bad:name", password_hash()).is_err());
        assert!(BasicAuthenticator::new(USERNAME, "not-a-hash").is_err());
    }

    #[test]
    fn one_listener_accepts_multiple_independent_users() {
        let auth = BasicAuthenticator::from_section(&AuthSection {
            enabled: true,
            mode: AuthMode::Basic,
            stealth: false,
            username: String::new(),
            password_hash: String::new(),
            users: vec![
                BasicUser {
                    username: "alice".into(),
                    password_hash: hash_password(b"alice-secret").unwrap(),
                    ..BasicUser::default()
                },
                BasicUser {
                    username: "bob".into(),
                    password_hash: hash_password(b"bob-secret").unwrap(),
                    ..BasicUser::default()
                },
            ],
        })
        .unwrap();

        assert!(auth.authenticate(Some(&authorization("alice", "alice-secret"))));
        assert!(auth.authenticate(Some(&authorization("bob", "bob-secret"))));
        assert!(!auth.authenticate(Some(&authorization("alice", "bob-secret"))));
        assert!(!auth.authenticate(Some(&authorization("carol", "alice-secret"))));
    }

    #[test]
    fn multi_user_configuration_rejects_duplicates_and_legacy_mixing() {
        let hash = hash_password(b"secret").unwrap();
        let duplicate = AuthSection {
            enabled: true,
            mode: AuthMode::Basic,
            stealth: false,
            username: String::new(),
            password_hash: String::new(),
            users: vec![
                BasicUser {
                    username: "alice".into(),
                    password_hash: hash.clone(),
                    ..BasicUser::default()
                },
                BasicUser {
                    username: "alice".into(),
                    password_hash: hash.clone(),
                    ..BasicUser::default()
                },
            ],
        };
        assert!(BasicAuthenticator::from_section(&duplicate).is_err());

        let mixed = AuthSection {
            username: "legacy".into(),
            password_hash: hash.clone(),
            users: vec![BasicUser {
                username: "alice".into(),
                password_hash: hash,
                ..BasicUser::default()
            }],
            ..duplicate
        };
        assert!(BasicAuthenticator::from_section(&mixed).is_err());
    }

    #[test]
    fn shared_credentials_replace_atomically_for_future_requests() {
        let shared = SharedBasicAuthenticator::new(
            BasicAuthenticator::new("alice", &hash_password(b"old-secret").unwrap()).unwrap(),
        );
        let old_header = authorization("alice", "old-secret");
        let AuthPrecheck::NeedsVerify {
            credential: old_credential,
            password: old_password,
        } = shared.precheck(Some(&old_header))
        else {
            panic!("old credential should precheck");
        };

        shared.replace(
            BasicAuthenticator::new("alice", &hash_password(b"new-secret").unwrap()).unwrap(),
        );
        assert!(
            old_credential.verify(&old_password),
            "an already queued request keeps one coherent credential snapshot"
        );
        assert!(!authenticate_shared(&shared, &old_header));
        assert!(authenticate_shared(
            &shared,
            &authorization("alice", "new-secret")
        ));
    }

    #[test]
    fn generated_hash_is_argon2id_and_salted() {
        let first = hash_password(b"secret").unwrap();
        let second = hash_password(b"secret").unwrap();
        assert!(first.starts_with("$argon2id$v=19$"));
        assert_ne!(first, second);
    }

    /// The expensive hash must be reachable only for a well-formed request
    /// naming the configured user; everything else has to be refused cheaply.
    #[test]
    fn precheck_refuses_bad_requests_without_hashing() {
        let hash = hash_password(b"correct-horse").unwrap();
        let auth = BasicAuthenticator::new("alice", &hash).unwrap();

        for value in [
            None,
            Some(b"".as_slice()),
            Some(b"Bearer token".as_slice()),
            Some(b"Basic !!not-base64!!".as_slice()),
            // Right shape, wrong user.
            Some(b"Basic Ym9iOmNvcnJlY3QtaG9yc2U=".as_slice()),
        ] {
            assert!(
                matches!(auth.precheck(value), AuthPrecheck::Rejected),
                "expected a cheap rejection for {value:?}"
            );
        }
    }

    #[test]
    fn precheck_then_verify_matches_end_to_end_authentication() {
        let hash = hash_password(b"correct-horse").unwrap();
        let auth = BasicAuthenticator::new("alice", &hash).unwrap();
        let good = b"Basic YWxpY2U6Y29ycmVjdC1ob3JzZQ==".as_slice();
        let bad = b"Basic YWxpY2U6d3JvbmctcGFzcw==".as_slice();

        let AuthPrecheck::NeedsVerify {
            credential,
            password,
        } = auth.precheck(Some(good))
        else {
            panic!("valid credentials should reach verification");
        };
        assert!(credential.verify(&password));
        assert!(auth.authenticate(Some(good)));

        let AuthPrecheck::NeedsVerify {
            credential,
            password,
        } = auth.precheck(Some(bad))
        else {
            panic!("a wrong password is only detectable by verifying it");
        };
        assert!(!credential.verify(&password));
        assert!(!auth.authenticate(Some(bad)));
    }

    #[test]
    fn lock_free_warm_cache_handles_concurrent_readers_and_updates() {
        let auth = Arc::new(BasicAuthenticator::new(USERNAME, password_hash()).unwrap());
        let good = authorization(USERNAME, PASSWORD);
        let wrong = authorization(USERNAME, "wrong-password");
        assert!(auth.authenticate(Some(&good)));

        let credential = Arc::clone(&auth.users[USERNAME.as_bytes()]);
        let writer = std::thread::spawn(move || {
            for round in 0..200 {
                let mut state = credential.verification.lock().unwrap();
                let digest = credential.cache_key.sign(PASSWORD.as_bytes());
                credential.record_success(
                    digest,
                    Instant::now() + Duration::from_secs(60 + round),
                    &mut state,
                );
            }
        });

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let auth = Arc::clone(&auth);
                let good = good.clone();
                let wrong = wrong.clone();
                std::thread::spawn(move || {
                    for _ in 0..2_000 {
                        assert!(matches!(
                            auth.precheck(Some(&good)),
                            AuthPrecheck::Authenticated(_)
                        ));
                        assert!(matches!(
                            auth.precheck(Some(&wrong)),
                            AuthPrecheck::NeedsVerify { .. }
                        ));
                    }
                })
            })
            .collect();

        writer.join().unwrap();
        for reader in readers {
            reader.join().unwrap();
        }
    }

    #[test]
    fn disabled_basic_user_is_rejected_before_hashing() {
        let auth = BasicAuthenticator::from_section_for_listener(
            &AuthSection {
                enabled: true,
                mode: AuthMode::Basic,
                stealth: true,
                username: String::new(),
                password_hash: String::new(),
                users: vec![
                    BasicUser {
                        username: "disabled-user".into(),
                        password_hash: password_hash().into(),
                        enabled: false,
                        ..BasicUser::default()
                    },
                    BasicUser {
                        username: USERNAME.into(),
                        password_hash: password_hash().into(),
                        ..BasicUser::default()
                    },
                ],
            },
            0,
        )
        .unwrap();

        let disabled_hdr = authorization("disabled-user", PASSWORD);
        assert!(matches!(
            auth.precheck(Some(&disabled_hdr)),
            AuthPrecheck::Rejected
        ));
        let enabled_hdr = authorization(USERNAME, PASSWORD);
        assert!(matches!(
            auth.precheck(Some(&enabled_hdr)),
            AuthPrecheck::NeedsVerify { .. }
        ));
    }

    #[test]
    fn still_authorizes_detects_disabled_rotated_removed_and_policy_edits() {
        let make_auth = |listener_index: usize, user: BasicUser| {
            BasicAuthenticator::from_section_for_listener(
                &AuthSection {
                    enabled: true,
                    mode: AuthMode::Basic,
                    stealth: true,
                    username: String::new(),
                    password_hash: String::new(),
                    users: vec![user],
                },
                listener_index,
            )
            .unwrap()
        };

        let base_user = BasicUser {
            username: "alice".into(),
            password_hash: hash_password(b"secret-1").unwrap(),
            account_id: Some("shared-alice".into()),
            max_tunnels: Some(2),
            ..BasicUser::default()
        };
        let initial = make_auth(0, base_user.clone());
        let AuthPrecheck::NeedsVerify { credential, .. } =
            initial.precheck(Some(&authorization("alice", "secret-1")))
        else {
            panic!("expected NeedsVerify");
        };
        let snapshot = credential.account();

        assert!(initial.still_authorizes(&snapshot));

        let same_other_salt = BasicUser {
            password_hash: base_user.password_hash.clone(),
            ..base_user.clone()
        };
        assert!(make_auth(0, same_other_salt).still_authorizes(&snapshot));
        assert!(!make_auth(1, base_user.clone()).still_authorizes(&snapshot));

        let disabled = BasicUser {
            enabled: false,
            ..base_user.clone()
        };
        assert!(!make_auth(0, disabled).still_authorizes(&snapshot));

        let rotated = BasicUser {
            password_hash: hash_password(b"secret-2").unwrap(),
            ..base_user.clone()
        };
        assert!(!make_auth(0, rotated).still_authorizes(&snapshot));

        let policy_changed = BasicUser {
            max_tunnels: Some(1),
            ..base_user.clone()
        };
        assert!(!make_auth(0, policy_changed).still_authorizes(&snapshot));

        let account_id_changed = BasicUser {
            account_id: Some("other-id".into()),
            ..base_user.clone()
        };
        assert!(!make_auth(0, account_id_changed).still_authorizes(&snapshot));

        let bad_disabled_id = BasicUser {
            enabled: false,
            account_id: Some("has space".into()),
            ..base_user.clone()
        };
        assert!(
            BasicAuthenticator::from_section_for_listener(
                &AuthSection {
                    enabled: true,
                    mode: AuthMode::Basic,
                    stealth: true,
                    username: String::new(),
                    password_hash: String::new(),
                    users: vec![bad_disabled_id],
                },
                0,
            )
            .is_err()
        );

        let renamed = BasicUser {
            username: "bob".into(),
            ..base_user
        };
        assert!(!make_auth(0, renamed).still_authorizes(&snapshot));
    }

    #[test]
    fn continuous_reload_disable_or_remove_then_restore_permanently_revokes_old_session() {
        let make_auth = |users: Vec<BasicUser>| {
            BasicAuthenticator::from_section_for_listener(
                &AuthSection {
                    enabled: true,
                    mode: AuthMode::Basic,
                    stealth: true,
                    username: String::new(),
                    password_hash: String::new(),
                    users,
                },
                0,
            )
            .unwrap()
        };
        let alice = BasicUser {
            username: "alice".into(),
            password_hash: hash_password(b"alice-secret").unwrap(),
            account_id: Some("shared-alice".into()),
            max_tunnels: Some(2),
            ..BasicUser::default()
        };
        let bob = BasicUser {
            username: "bob".into(),
            password_hash: hash_password(b"bob-secret").unwrap(),
            ..BasicUser::default()
        };

        let shared = SharedBasicAuthenticator::new(make_auth(vec![alice.clone(), bob.clone()]));
        let AuthPrecheck::NeedsVerify {
            credential: c_a, ..
        } = shared.precheck(Some(&authorization("alice", "alice-secret")))
        else {
            panic!("expected alice credential");
        };
        let alice_initial = c_a.account();
        let AuthPrecheck::NeedsVerify {
            credential: c_b, ..
        } = shared.precheck(Some(&authorization("bob", "bob-secret")))
        else {
            panic!("expected bob credential");
        };
        let bob_initial = c_b.account();

        // Reload 1: disable alice -> Reload 2: restore identical alice.
        shared.replace(make_auth(vec![
            BasicUser {
                enabled: false,
                ..alice.clone()
            },
            bob.clone(),
        ]));
        shared.replace(make_auth(vec![alice.clone(), bob.clone()]));
        assert!(!shared.still_authorizes(&alice_initial));
        assert!(shared.still_authorizes(&bob_initial));

        // Fresh login after restore gets the new epoch and survives an unrelated reload.
        let AuthPrecheck::NeedsVerify {
            credential: c_a2, ..
        } = shared.precheck(Some(&authorization("alice", "alice-secret")))
        else {
            panic!("expected restored alice credential");
        };
        let alice_restored = c_a2.account();
        assert_ne!(
            alice_restored.revocation_epoch(),
            alice_initial.revocation_epoch()
        );
        assert!(shared.still_authorizes(&alice_restored));

        // Reload 3: remove alice -> Reload 4: re-add identical alice.
        shared.replace(make_auth(vec![bob.clone()]));
        shared.replace(make_auth(vec![alice.clone(), bob.clone()]));
        assert!(!shared.still_authorizes(&alice_initial));
        assert!(!shared.still_authorizes(&alice_restored));
        assert!(shared.still_authorizes(&bob_initial));

        // Reload 5: tweak alice policy -> Reload 6: revert alice policy.
        let AuthPrecheck::NeedsVerify {
            credential: c_a3, ..
        } = shared.precheck(Some(&authorization("alice", "alice-secret")))
        else {
            panic!("expected re-added alice credential");
        };
        let alice_readded = c_a3.account();
        assert!(shared.still_authorizes(&alice_readded));
        shared.replace(make_auth(vec![
            BasicUser {
                max_tunnels: Some(1),
                ..alice.clone()
            },
            bob.clone(),
        ]));
        shared.replace(make_auth(vec![alice, bob]));
        assert!(!shared.still_authorizes(&alice_readded));
        assert!(shared.still_authorizes(&bob_initial));
    }
}
