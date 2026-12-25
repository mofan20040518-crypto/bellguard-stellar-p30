#![no_std]

mod types;

use soroban_sdk::{
    contract, contractimpl, symbol_short, token, Address, Bytes, BytesN, Env, MuxedAddress, Vec,
};
pub use types::{
    AgentVault, DataKey, PaymentStream, VaultConfig, VaultError, VaultMetrics, DAY_SECS,
    PQ_ACTION_FREEZE, PQ_ACTION_UNFREEZE, PQ_CONTEXT,
};

#[contract]
pub struct BellGuardContract;

fn load_config(env: &Env) -> Result<VaultConfig, VaultError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(VaultError::NotInitialized)
}

fn save_config(env: &Env, cfg: &VaultConfig) {
    env.storage().instance().set(&DataKey::Config, cfg);
}

fn load_metrics(env: &Env) -> VaultMetrics {
    env.storage()
        .instance()
        .get(&DataKey::Metrics)
        .unwrap_or(VaultMetrics {
            total_agents: 0,
            total_deposited: 0,
            total_paid: 0,
            total_streams_opened: 0,
            total_pq_interventions: 0,
        })
}

fn save_metrics(env: &Env, m: &VaultMetrics) {
    env.storage().instance().set(&DataKey::Metrics, m);
}

fn load_agent(env: &Env, sub_id: u64) -> Result<AgentVault, VaultError> {
    env.storage()
        .persistent()
        .get(&DataKey::Agent(sub_id))
        .ok_or(VaultError::AgentNotFound)
}

fn save_agent(env: &Env, agent: &AgentVault) {
    env.storage()
        .persistent()
        .set(&DataKey::Agent(agent.sub_id), agent);
}

fn load_stream(env: &Env, stream_id: u64) -> Result<PaymentStream, VaultError> {
    env.storage()
        .persistent()
        .get(&DataKey::Stream(stream_id))
        .ok_or(VaultError::StreamNotFound)
}

fn save_stream(env: &Env, stream: &PaymentStream) {
    env.storage()
        .persistent()
        .set(&DataKey::Stream(stream.stream_id), stream);
}

fn is_whitelisted(whitelist: &Vec<Address>, target: &Address) -> bool {
    let mut i = 0;
    while i < whitelist.len() {
        if let Some(addr) = whitelist.get(i) {
            if addr == *target {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Deterministic, replay-protected domain payload signed by the owner's FIPS 204 ML-DSA-44 key.
/// Layout: "BG30" (4B) || action (4B BE) || nonce (8B BE) || target_sub_id (8B BE) || all_flag (1B) || contract_xdr_hash (32B)
fn compose_pq_message(
    env: &Env,
    action: u32,
    nonce: u64,
    target_sub_id: u64,
    all_flag: bool,
) -> Bytes {
    let mut msg = Bytes::from_slice(env, b"BG30");
    msg.append(&Bytes::from_slice(env, &action.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &nonce.to_be_bytes()));
    msg.append(&Bytes::from_slice(env, &target_sub_id.to_be_bytes()));
    let flag_byte: [u8; 1] = [if all_flag { 1 } else { 0 }];
    msg.append(&Bytes::from_slice(env, &flag_byte));
    // Bind strictly to this contract address (cross-contract replay impossible).
    let contract_str = env.current_contract_address().to_string();
    let mut buf = [0u8; 64];
    let slen = contract_str.len() as usize;
    let copy_len = if slen > 64 { 64 } else { slen };
    contract_str.copy_into_slice(&mut buf[..copy_len]);
    let addr_hash = env
        .crypto()
        .sha256(&Bytes::from_slice(env, &buf[..copy_len]));
    msg.append(&Bytes::from_slice(env, &addr_hash.to_array()));
    msg
}

#[contractimpl]
impl BellGuardContract {
    /// Initialize the singleton BellGuard vault with an owner, a token (XLM SAC or SEP-41),
    /// and a Protocol 30 CAP-0087 FIPS 204 ML-DSA-44 post-quantum emergency public key (1312 bytes).
    pub fn init(
        env: Env,
        owner: Address,
        token: Address,
        pq_pubkey: BytesN<1312>,
    ) -> Result<(), VaultError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(VaultError::AlreadyInitialized);
        }
        owner.require_auth();
        let cfg = VaultConfig {
            owner: owner.clone(),
            token,
            pq_pubkey,
            pq_nonce: 0,
            global_frozen: false,
            next_stream_id: 1,
        };
        save_config(&env, &cfg);
        save_metrics(
            &env,
            &VaultMetrics {
                total_agents: 0,
                total_deposited: 0,
                total_paid: 0,
                total_streams_opened: 0,
                total_pq_interventions: 0,
            },
        );
        env.events().publish((symbol_short!("init"),), (owner,));
        Ok(())
    }

    /// Register an isolated AI Agent sub-vault mapped to a Protocol 30 CAP-0084 Muxed contract sub-ID (`u64`).
    /// Zero extra contract deployments required even for 1,000,000+ autonomous agents.
    pub fn register_agent(
        env: Env,
        sub_id: u64,
        operator: Address,
        max_per_tx: i128,
        daily_limit: i128,
        min_interval_secs: u64,
        whitelist: Vec<Address>,
    ) -> Result<(), VaultError> {
        let cfg = load_config(&env)?;
        cfg.owner.require_auth();
        if max_per_tx <= 0 || daily_limit < max_per_tx || whitelist.is_empty() {
            return Err(VaultError::InvalidPolicy);
        }
        if env.storage().persistent().has(&DataKey::Agent(sub_id)) {
            return Err(VaultError::AgentAlreadyExists);
        }
        let now = env.ledger().timestamp();
        let agent = AgentVault {
            sub_id,
            operator: operator.clone(),
            balance: 0,
            reserved: 0,
            max_per_tx,
            daily_limit,
            spent_today: 0,
            window_start: now,
            min_interval_secs,
            last_tx_ts: 0,
            frozen: false,
            whitelist,
            tx_count: 0,
        };
        save_agent(&env, &agent);

        let mut metrics = load_metrics(&env);
        metrics.total_agents = metrics
            .total_agents
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_metrics(&env, &metrics);

        env.events()
            .publish((symbol_short!("reg_agt"), sub_id), (operator, max_per_tx, daily_limit));
        Ok(())
    }

    /// Deposit tokens directly into a specific AI Agent sub-vault via a Protocol 30 CAP-0084 `MuxedAddress`.
    /// Parses `to_muxed.id()` to route funds cleanly into that agent's isolated balance ledger.
    pub fn deposit_muxed(
        env: Env,
        from: Address,
        to_muxed: MuxedAddress,
        amount: i128,
    ) -> Result<i128, VaultError> {
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let cfg = load_config(&env)?;
        if cfg.global_frozen {
            return Err(VaultError::VaultFrozen);
        }
        // CAP-0084: verify the underlying target address is THIS contract and extract the muxed sub-ID.
        if to_muxed.address() != env.current_contract_address() {
            return Err(VaultError::MuxedTargetMismatch);
        }
        let sub_id = to_muxed.id().ok_or(VaultError::MissingMuxedId)?;

        let mut agent = load_agent(&env, sub_id)?;
        from.require_auth();

        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&from, &env.current_contract_address(), &amount);

        agent.balance = agent
            .balance
            .checked_add(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_agent(&env, &agent);

        let mut metrics = load_metrics(&env);
        metrics.total_deposited = metrics
            .total_deposited
            .checked_add(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_metrics(&env, &metrics);

        env.events()
            .publish((symbol_short!("dep_mux"), sub_id), (from, amount, agent.balance));
        Ok(agent.balance)
    }

    /// Execute a policy-guarded autonomous AI Agent payment.
    /// Enforces: global freeze, agent freeze, operator auth, recipient whitelist, per-tx cap,
    /// anti-drain rate-limit interval, rolling 24h daily budget, and strict CEI balance update.
    pub fn agent_pay(
        env: Env,
        sub_id: u64,
        recipient: Address,
        amount: i128,
        memo_hash: BytesN<32>,
    ) -> Result<i128, VaultError> {
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let cfg = load_config(&env)?;
        if cfg.global_frozen {
            return Err(VaultError::VaultFrozen);
        }
        let mut agent = load_agent(&env, sub_id)?;
        if agent.frozen {
            return Err(VaultError::AgentFrozen);
        }
        agent.operator.require_auth();

        if !is_whitelisted(&agent.whitelist, &recipient) {
            return Err(VaultError::RecipientNotWhitelisted);
        }
        if amount > agent.max_per_tx {
            return Err(VaultError::ExceedsPerTxLimit);
        }

        let now = env.ledger().timestamp();
        if agent.tx_count > 0
            && agent.min_interval_secs > 0
            && now < agent.last_tx_ts.saturating_add(agent.min_interval_secs)
        {
            return Err(VaultError::RateLimitTriggered);
        }

        // Rolling 24h budget window reset
        if now >= agent.window_start.saturating_add(DAY_SECS) {
            agent.window_start = now;
            agent.spent_today = 0;
        }
        let new_spent = agent
            .spent_today
            .checked_add(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;
        if new_spent > agent.daily_limit {
            return Err(VaultError::ExceedsDailyLimit);
        }

        let available = agent
            .balance
            .checked_sub(agent.reserved)
            .ok_or(VaultError::InsufficientAgentBalance)?;
        if amount > available {
            return Err(VaultError::InsufficientAgentBalance);
        }

        // Effects before interaction (CEI)
        agent.balance = agent
            .balance
            .checked_sub(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;
        agent.spent_today = new_spent;
        agent.last_tx_ts = now;
        agent.tx_count = agent
            .tx_count
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_agent(&env, &agent);

        let mut metrics = load_metrics(&env);
        metrics.total_paid = metrics
            .total_paid
            .checked_add(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_metrics(&env, &metrics);

        // External token transfer
        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &recipient, &amount);

        env.events()
            .publish((symbol_short!("agt_pay"), sub_id), (recipient, amount, memo_hash));
        Ok(agent.balance)
    }

    /// Open a budgeted streaming micropayment channel (MPP / AI inference metering).
    /// Reserves `max_budget` inside the agent's sub-vault so concurrent calls cannot overspend.
    pub fn open_stream(
        env: Env,
        sub_id: u64,
        recipient: Address,
        rate_per_sec: i128,
        max_budget: i128,
    ) -> Result<u64, VaultError> {
        if rate_per_sec <= 0 || max_budget <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let mut cfg = load_config(&env)?;
        if cfg.global_frozen {
            return Err(VaultError::VaultFrozen);
        }
        let mut agent = load_agent(&env, sub_id)?;
        if agent.frozen {
            return Err(VaultError::AgentFrozen);
        }
        agent.operator.require_auth();

        if !is_whitelisted(&agent.whitelist, &recipient) {
            return Err(VaultError::RecipientNotWhitelisted);
        }
        if max_budget > agent.daily_limit {
            return Err(VaultError::ExceedsDailyLimit);
        }
        let available = agent
            .balance
            .checked_sub(agent.reserved)
            .ok_or(VaultError::InsufficientAgentBalance)?;
        if max_budget > available {
            return Err(VaultError::InsufficientAgentBalance);
        }

        let stream_id = cfg.next_stream_id;
        cfg.next_stream_id = cfg
            .next_stream_id
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_config(&env, &cfg);

        agent.reserved = agent
            .reserved
            .checked_add(max_budget)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_agent(&env, &agent);

        let stream = PaymentStream {
            stream_id,
            sub_id,
            recipient: recipient.clone(),
            rate_per_sec,
            max_budget,
            settled: 0,
            start_ts: env.ledger().timestamp(),
            active: true,
        };
        save_stream(&env, &stream);

        let mut metrics = load_metrics(&env);
        metrics.total_streams_opened = metrics
            .total_streams_opened
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_metrics(&env, &metrics);

        env.events()
            .publish((symbol_short!("stm_opn"), stream_id), (sub_id, recipient, rate_per_sec, max_budget));
        Ok(stream_id)
    }

    /// Settle accrued streaming fees up to current ledger timestamp (callable by recipient or operator).
    pub fn settle_stream(env: Env, stream_id: u64) -> Result<i128, VaultError> {
        let cfg = load_config(&env)?;
        if cfg.global_frozen {
            return Err(VaultError::VaultFrozen);
        }
        let mut stream = load_stream(&env, stream_id)?;
        if !stream.active {
            return Err(VaultError::StreamInactive);
        }
        let mut agent = load_agent(&env, stream.sub_id)?;
        if agent.frozen {
            return Err(VaultError::AgentFrozen);
        }

        let now = env.ledger().timestamp();
        let elapsed = now.saturating_sub(stream.start_ts) as i128;
        let accrued_raw = elapsed
            .checked_mul(stream.rate_per_sec)
            .ok_or(VaultError::ArithmeticOverflow)?;
        let accrued_capped = if accrued_raw > stream.max_budget {
            stream.max_budget
        } else {
            accrued_raw
        };
        let due = accrued_capped
            .checked_sub(stream.settled)
            .ok_or(VaultError::ArithmeticOverflow)?;
        if due <= 0 {
            return Ok(0);
        }

        // Effects first
        stream.settled = accrued_capped;
        if stream.settled >= stream.max_budget {
            stream.active = false;
        }
        save_stream(&env, &stream);

        agent.balance = agent
            .balance
            .checked_sub(due)
            .ok_or(VaultError::ArithmeticOverflow)?;
        agent.reserved = agent
            .reserved
            .checked_sub(due)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_agent(&env, &agent);

        let mut metrics = load_metrics(&env);
        metrics.total_paid = metrics
            .total_paid
            .checked_add(due)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_metrics(&env, &metrics);

        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &stream.recipient, &due);

        env.events()
            .publish((symbol_short!("stm_set"), stream_id), (stream.recipient, due, stream.settled));
        Ok(due)
    }

    /// Close a stream early: pays accrued amount to recipient and immediately releases unspent reserve back to agent.
    pub fn close_stream(env: Env, stream_id: u64) -> Result<i128, VaultError> {
        let cfg = load_config(&env)?;
        let mut stream = load_stream(&env, stream_id)?;
        if !stream.active {
            return Err(VaultError::StreamInactive);
        }
        let mut agent = load_agent(&env, stream.sub_id)?;
        agent.operator.require_auth();

        let now = env.ledger().timestamp();
        let elapsed = now.saturating_sub(stream.start_ts) as i128;
        let accrued_raw = elapsed
            .checked_mul(stream.rate_per_sec)
            .ok_or(VaultError::ArithmeticOverflow)?;
        let accrued_capped = if accrued_raw > stream.max_budget {
            stream.max_budget
        } else {
            accrued_raw
        };
        let due = accrued_capped
            .checked_sub(stream.settled)
            .ok_or(VaultError::ArithmeticOverflow)?;
        let unspent_reserve = stream
            .max_budget
            .checked_sub(accrued_capped)
            .ok_or(VaultError::ArithmeticOverflow)?;

        stream.settled = accrued_capped;
        stream.active = false;
        save_stream(&env, &stream);

        let total_release = due
            .checked_add(unspent_reserve)
            .ok_or(VaultError::ArithmeticOverflow)?;
        agent.reserved = agent
            .reserved
            .checked_sub(total_release)
            .ok_or(VaultError::ArithmeticOverflow)?;
        if due > 0 {
            agent.balance = agent
                .balance
                .checked_sub(due)
                .ok_or(VaultError::ArithmeticOverflow)?;
        }
        save_agent(&env, &agent);

        if due > 0 {
            let mut metrics = load_metrics(&env);
            metrics.total_paid = metrics
                .total_paid
                .checked_add(due)
                .ok_or(VaultError::ArithmeticOverflow)?;
            save_metrics(&env, &metrics);

            let token_client = token::Client::new(&env, &cfg.token);
            token_client.transfer(&env.current_contract_address(), &stream.recipient, &due);
        }

        env.events().publish(
            (symbol_short!("stm_cls"), stream_id),
            (due, unspent_reserve),
        );
        Ok(unspent_reserve)
    }

    /// Protocol 30 CAP-0087 Post-Quantum Emergency Freeze!
    /// Permissionless relayer can submit an offline FIPS 204 ML-DSA-44 signature from the owner's PQ key
    /// to halt a rogue agent (`freeze_all=false`) or the entire vault (`freeze_all=true`).
    pub fn pq_emergency_freeze(
        env: Env,
        nonce: u64,
        target_sub_id: u64,
        freeze_all: bool,
        pq_sig: BytesN<2420>,
    ) -> Result<(), VaultError> {
        let mut cfg = load_config(&env)?;
        if nonce != cfg.pq_nonce {
            return Err(VaultError::InvalidNonce);
        }
        let msg = compose_pq_message(&env, PQ_ACTION_FREEZE, nonce, target_sub_id, freeze_all);
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        // Native Protocol 30 host verification — panics cleanly if signature is forged or tampered!
        env.crypto()
            .ml_dsa_44_verify(&cfg.pq_pubkey, &msg, &pq_sig, &ctx);

        cfg.pq_nonce = cfg
            .pq_nonce
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        if freeze_all {
            cfg.global_frozen = true;
        } else {
            let mut agent = load_agent(&env, target_sub_id)?;
            agent.frozen = true;
            save_agent(&env, &agent);
        }
        save_config(&env, &cfg);

        let mut metrics = load_metrics(&env);
        metrics.total_pq_interventions = metrics
            .total_pq_interventions
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_metrics(&env, &metrics);

        env.events()
            .publish((symbol_short!("pq_frz"), target_sub_id), (freeze_all, nonce));
        Ok(())
    }

    /// Protocol 30 CAP-0087 Post-Quantum Unfreeze (same FIPS 204 ML-DSA-44 verification + replay protection).
    pub fn pq_emergency_unfreeze(
        env: Env,
        nonce: u64,
        target_sub_id: u64,
        unfreeze_all: bool,
        pq_sig: BytesN<2420>,
    ) -> Result<(), VaultError> {
        let mut cfg = load_config(&env)?;
        if nonce != cfg.pq_nonce {
            return Err(VaultError::InvalidNonce);
        }
        let msg = compose_pq_message(&env, PQ_ACTION_UNFREEZE, nonce, target_sub_id, unfreeze_all);
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        env.crypto()
            .ml_dsa_44_verify(&cfg.pq_pubkey, &msg, &pq_sig, &ctx);

        cfg.pq_nonce = cfg
            .pq_nonce
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        if unfreeze_all {
            cfg.global_frozen = false;
        } else {
            let mut agent = load_agent(&env, target_sub_id)?;
            agent.frozen = false;
            save_agent(&env, &agent);
        }
        save_config(&env, &cfg);

        let mut metrics = load_metrics(&env);
        metrics.total_pq_interventions = metrics
            .total_pq_interventions
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_metrics(&env, &metrics);

        env.events()
            .publish((symbol_short!("pq_unfrz"), target_sub_id), (unfreeze_all, nonce));
        Ok(())
    }

    /// Owner sweeps unreserved funds from an agent sub-vault back to a treasury address.
    pub fn owner_withdraw(
        env: Env,
        sub_id: u64,
        to: Address,
        amount: i128,
    ) -> Result<i128, VaultError> {
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let cfg = load_config(&env)?;
        cfg.owner.require_auth();

        let mut agent = load_agent(&env, sub_id)?;
        let available = agent
            .balance
            .checked_sub(agent.reserved)
            .ok_or(VaultError::InsufficientAgentBalance)?;
        if amount > available {
            return Err(VaultError::InsufficientAgentBalance);
        }
        agent.balance = agent
            .balance
            .checked_sub(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;
        save_agent(&env, &agent);

        let token_client = token::Client::new(&env, &cfg.token);
        token_client.transfer(&env.current_contract_address(), &to, &amount);

        env.events()
            .publish((symbol_short!("own_wdr"), sub_id), (to, amount, agent.balance));
        Ok(agent.balance)
    }

    // ---- Read-only queries (used by CLI, tests, and live Testnet dashboard) ----

    pub fn build_pq_payload(
        env: Env,
        action: u32,
        nonce: u64,
        target_sub_id: u64,
        all_flag: bool,
    ) -> Bytes {
        compose_pq_message(&env, action, nonce, target_sub_id, all_flag)
    }

    pub fn get_config(env: Env) -> Result<VaultConfig, VaultError> {
        load_config(&env)
    }

    pub fn get_agent(env: Env, sub_id: u64) -> Result<AgentVault, VaultError> {
        load_agent(&env, sub_id)
    }

    pub fn get_stream(env: Env, stream_id: u64) -> Result<PaymentStream, VaultError> {
        load_stream(&env, stream_id)
    }

    pub fn get_metrics(env: Env) -> VaultMetrics {
        load_metrics(&env)
    }
}

#[cfg(test)]
mod test;
