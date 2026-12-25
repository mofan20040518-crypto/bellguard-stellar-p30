use soroban_sdk::{contracterror, contracttype, Address, BytesN, Vec};

pub const DAY_SECS: u64 = 86_400;
pub const PQ_CONTEXT: &[u8] = b"BellGuard-P30-MLDSA44-v1";
pub const PQ_ACTION_FREEZE: u32 = 1;
pub const PQ_ACTION_UNFREEZE: u32 = 2;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    VaultFrozen = 3,
    AgentNotFound = 4,
    AgentAlreadyExists = 5,
    AgentFrozen = 6,
    InvalidAmount = 7,
    InvalidPolicy = 8,
    MuxedTargetMismatch = 9,
    MissingMuxedId = 10,
    RecipientNotWhitelisted = 11,
    ExceedsPerTxLimit = 12,
    ExceedsDailyLimit = 13,
    RateLimitTriggered = 14,
    InsufficientAgentBalance = 15,
    StreamNotFound = 16,
    StreamInactive = 17,
    InvalidNonce = 18,
    ArithmeticOverflow = 19,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub token: Address,
    pub pq_pubkey: BytesN<1312>,
    pub pq_nonce: u64,
    pub global_frozen: bool,
    pub next_stream_id: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVault {
    pub sub_id: u64,
    pub operator: Address,
    pub balance: i128,
    pub reserved: i128,
    pub max_per_tx: i128,
    pub daily_limit: i128,
    pub spent_today: i128,
    pub window_start: u64,
    pub min_interval_secs: u64,
    pub last_tx_ts: u64,
    pub frozen: bool,
    pub whitelist: Vec<Address>,
    pub tx_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentStream {
    pub stream_id: u64,
    pub sub_id: u64,
    pub recipient: Address,
    pub rate_per_sec: i128,
    pub max_budget: i128,
    pub settled: i128,
    pub start_ts: u64,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultMetrics {
    pub total_agents: u64,
    pub total_deposited: i128,
    pub total_paid: i128,
    pub total_streams_opened: u64,
    pub total_pq_interventions: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Metrics,
    Agent(u64),
    Stream(u64),
}
