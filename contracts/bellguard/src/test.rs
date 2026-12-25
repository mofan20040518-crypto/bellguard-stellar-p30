#![cfg(test)]

use super::*;
use ml_dsa::{ExpandedSigningKey, MlDsa44};
use soroban_sdk::{
    testutils::{Address as _, Ledger, MuxedAddress as _},
    token::{Client as TokenClient, StellarAssetClient},
    Address, BytesN, Env, MuxedAddress, Vec,
};

fn make_pq_keypair(seed_byte: u8) -> (ExpandedSigningKey<MlDsa44>, [u8; 1312]) {
    let seed = [seed_byte; 32];
    let sk = ExpandedSigningKey::<MlDsa44>::from_seed(&seed.into());
    let vk_bytes: [u8; 1312] = sk
        .verifying_key()
        .encode()
        .as_slice()
        .try_into()
        .expect("ML-DSA-44 public key must be 1312 bytes");
    (sk, vk_bytes)
}

fn sign_pq(sk: &ExpandedSigningKey<MlDsa44>, msg: &[u8]) -> [u8; 2420] {
    let sig = sk
        .sign_deterministic(msg, PQ_CONTEXT)
        .expect("FIPS 204 ML-DSA-44 deterministic sign failed");
    sig.encode()
        .as_slice()
        .try_into()
        .expect("ML-DSA-44 signature must be 2420 bytes")
}

fn setup_vault() -> (
    Env,
    Address,
    Address,
    Address,
    ExpandedSigningKey<MlDsa44>,
) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_766_600_000;
    });

    let owner = Address::generate(&env);
    let token_admin_addr = Address::generate(&env);
    let token_sac = env.register_stellar_asset_contract_v2(token_admin_addr);
    let token_addr = token_sac.address();

    let contract_id = env.register(BellGuardContract, ());
    let client = BellGuardContractClient::new(&env, &contract_id);

    let (pq_sk, pq_pk) = make_pq_keypair(0x42);
    let pq_pk_n = BytesN::from_array(&env, &pq_pk);
    client.init(&owner, &token_addr, &pq_pk_n);

    (env, contract_id, owner, token_addr, pq_sk)
}

#[test]
fn test_muxed_multi_agent_isolation_and_payment() {
    let (env, contract_id, owner, token_addr, _sk) = setup_vault();
    let client = BellGuardContractClient::new(&env, &contract_id);
    let token_admin = StellarAssetClient::new(&env, &token_addr);
    let token = TokenClient::new(&env, &token_addr);

    let agent1_op = Address::generate(&env);
    let agent2_op = Address::generate(&env);
    let vendor_api = Address::generate(&env);

    let mut wl = Vec::new(&env);
    wl.push_back(vendor_api.clone());

    // Register two agents under the SINGLE BellGuard contract via distinct CAP-0084 Muxed sub-IDs
    client.register_agent(&1001, &agent1_op, &500, &2_000, &10, &wl);
    client.register_agent(&2002, &agent2_op, &300, &1_000, &5, &wl);

    token_admin.mint(&owner, &10_000);

    // Deposit to Agent #1001 and Agent #2002 using CAP-0084 Muxed contract addresses
    let mux1 = MuxedAddress::new(contract_id.clone(), 1001);
    let mux2 = MuxedAddress::new(contract_id.clone(), 2002);
    assert_eq!(client.deposit_muxed(&owner, &mux1, &4_000), 4_000);
    assert_eq!(client.deposit_muxed(&owner, &mux2, &1_500), 1_500);

    assert_eq!(client.get_agent(&1001).balance, 4_000);
    assert_eq!(client.get_agent(&2002).balance, 1_500);

    // Agent #1001 executes legitimate payment to whitelisted vendor
    let memo = BytesN::from_array(&env, &[7u8; 32]);
    assert_eq!(client.agent_pay(&1001, &vendor_api, &400, &memo), 3_600);
    assert_eq!(token.balance(&vendor_api), 400);
    // Agent #2002 balance strictly untouched
    assert_eq!(client.get_agent(&2002).balance, 1_500);
}

#[test]
fn test_adversarial_prompt_injection_defenses() {
    let (env, contract_id, owner, token_addr, _sk) = setup_vault();
    let client = BellGuardContractClient::new(&env, &contract_id);
    let token_admin = StellarAssetClient::new(&env, &token_addr);

    let agent_op = Address::generate(&env);
    let good_vendor = Address::generate(&env);
    let attacker_wallet = Address::generate(&env);

    let mut wl = Vec::new(&env);
    wl.push_back(good_vendor.clone());
    // max_per_tx=500, daily_limit=900, min_interval=30s
    client.register_agent(&77, &agent_op, &500, &900, &30, &wl);
    token_admin.mint(&owner, &5_000);
    let mux = MuxedAddress::new(contract_id.clone(), 77);
    client.deposit_muxed(&owner, &mux, &5_000);

    let memo = BytesN::from_array(&env, &[1u8; 32]);

    // Attack 1: Prompt injection tries to exfiltrate to attacker's non-whitelisted address
    assert_eq!(
        client.try_agent_pay(&77, &attacker_wallet, &100, &memo),
        Err(Ok(VaultError::RecipientNotWhitelisted))
    );

    // Attack 2: Oversized single payment exceeding max_per_tx (500)
    assert_eq!(
        client.try_agent_pay(&77, &good_vendor, &501, &memo),
        Err(Ok(VaultError::ExceedsPerTxLimit))
    );

    // Legitimate call #1: 500 succeeds
    assert_eq!(client.agent_pay(&77, &good_vendor, &500, &memo), 4_500);

    // Attack 3: Rapid loop drain within min_interval_secs (only 5s elapsed < 30s)
    env.ledger().with_mut(|li| li.timestamp += 5);
    assert_eq!(
        client.try_agent_pay(&77, &good_vendor, &200, &memo),
        Err(Ok(VaultError::RateLimitTriggered))
    );

    // Attack 4: Wait 35s, try draining another 450 (500 + 450 = 950 > daily_limit 900)
    env.ledger().with_mut(|li| li.timestamp += 35);
    assert_eq!(
        client.try_agent_pay(&77, &good_vendor, &450, &memo),
        Err(Ok(VaultError::ExceedsDailyLimit))
    );

    // Legitimate 400 fits within remaining daily limit (500 + 400 = 900)
    assert_eq!(client.agent_pay(&77, &good_vendor, &400, &memo), 4_100);

    // After 24h rolling window elapses, daily budget cleanly resets!
    env.ledger().with_mut(|li| li.timestamp += DAY_SECS + 1);
    assert_eq!(client.agent_pay(&77, &good_vendor, &500, &memo), 3_600);
}

#[test]
fn test_streaming_micropayment_channel_settle_and_refund() {
    let (env, contract_id, owner, token_addr, _sk) = setup_vault();
    let client = BellGuardContractClient::new(&env, &contract_id);
    let token_admin = StellarAssetClient::new(&env, &token_addr);
    let token = TokenClient::new(&env, &token_addr);

    let agent_op = Address::generate(&env);
    let llm_provider = Address::generate(&env);
    let mut wl = Vec::new(&env);
    wl.push_back(llm_provider.clone());

    client.register_agent(&88, &agent_op, &1_000, &5_000, &0, &wl);
    token_admin.mint(&owner, &5_000);
    client.deposit_muxed(&owner, &MuxedAddress::new(contract_id.clone(), 88), &5_000);

    // Open stream: 10 stroops/sec, max budget 1_000 reserved
    let sid = client.open_stream(&88, &llm_provider, &10, &1_000);
    assert_eq!(sid, 1);
    assert_eq!(client.get_agent(&88).reserved, 1_000);

    // Advance 25 seconds -> settle 250 stroops
    env.ledger().with_mut(|li| li.timestamp += 25);
    assert_eq!(client.settle_stream(&sid), 250);
    assert_eq!(token.balance(&llm_provider), 250);
    assert_eq!(client.get_agent(&88).reserved, 750);

    // Advance 15 more seconds (40s total -> 400 accrued, 150 newly due) and close early -> 600 refunded
    env.ledger().with_mut(|li| li.timestamp += 15);
    let refunded = client.close_stream(&sid);
    assert_eq!(refunded, 600);
    assert_eq!(token.balance(&llm_provider), 400);
    assert_eq!(client.get_agent(&88).reserved, 0);
    assert_eq!(client.get_agent(&88).balance, 4_600);
}

#[test]
fn test_protocol30_mldsa44_post_quantum_emergency_freeze_and_replay_guard() {
    let (env, contract_id, owner, token_addr, pq_sk) = setup_vault();
    let client = BellGuardContractClient::new(&env, &contract_id);
    let token_admin = StellarAssetClient::new(&env, &token_addr);

    let agent_op = Address::generate(&env);
    let vendor = Address::generate(&env);
    let mut wl = Vec::new(&env);
    wl.push_back(vendor.clone());
    client.register_agent(&501, &agent_op, &1_000, &5_000, &0, &wl);
    token_admin.mint(&owner, &3_000);
    client.deposit_muxed(&owner, &MuxedAddress::new(contract_id.clone(), 501), &3_000);

    // 1. Build deterministic domain-separated payload directly from contract
    let payload = client.build_pq_payload(&PQ_ACTION_FREEZE, &0, &501, &false);
    let mut raw = [0u8; 64];
    let plen = payload.len() as usize;
    payload.copy_into_slice(&mut raw[..plen]);

    // 2. Sign offline with real NIST FIPS 204 ML-DSA-44 post-quantum secret key
    let sig_arr = sign_pq(&pq_sk, &raw[..plen]);
    let sig_n = BytesN::from_array(&env, &sig_arr);

    // 3. Execute permissionless ML-DSA-44 freeze on Agent #501 -> verified natively by Protocol 30 host!
    client.pq_emergency_freeze(&0, &501, &false, &sig_n);
    assert!(client.get_agent(&501).frozen);
    assert_eq!(client.get_config().pq_nonce, 1);

    // 4. Compromised agent is instantly blocked on-chain!
    let memo = BytesN::from_array(&env, &[9u8; 32]);
    assert_eq!(
        client.try_agent_pay(&501, &vendor, &10, &memo),
        Err(Ok(VaultError::AgentFrozen))
    );

    // 5. Replay attack with old nonce=0 is strictly rejected!
    assert_eq!(
        client.try_pq_emergency_freeze(&0, &501, &false, &sig_n),
        Err(Ok(VaultError::InvalidNonce))
    );

    // 6. Unfreeze with nonce=1 and fresh ML-DSA-44 signature succeeds!
    let unfreeze_payload = client.build_pq_payload(&PQ_ACTION_UNFREEZE, &1, &501, &false);
    let ulen = unfreeze_payload.len() as usize;
    unfreeze_payload.copy_into_slice(&mut raw[..ulen]);
    let sig2 = BytesN::from_array(&env, &sign_pq(&pq_sk, &raw[..ulen]));
    client.pq_emergency_unfreeze(&1, &501, &false, &sig2);
    assert!(!client.get_agent(&501).frozen);

    // Payment resumes cleanly & owner can sweep unused funds
    assert_eq!(client.agent_pay(&501, &vendor, &200, &memo), 2_800);
    assert_eq!(client.owner_withdraw(&501, &owner, &1_000), 1_800);
    assert_eq!(client.get_metrics().total_pq_interventions, 2);
}

#[test]
#[should_panic]
fn test_mldsa44_rejects_forged_signature() {
    let (env, contract_id, _owner, _token_addr, _pq_sk) = setup_vault();
    let client = BellGuardContractClient::new(&env, &contract_id);

    // Attacker signs with a different ML-DSA-44 keypair -> Protocol 30 host verifier MUST panic/reject!
    let (wrong_sk, _wrong_pk) = make_pq_keypair(0x99);
    let payload = client.build_pq_payload(&PQ_ACTION_FREEZE, &0, &0, &true);
    let mut raw = [0u8; 64];
    let plen = payload.len() as usize;
    payload.copy_into_slice(&mut raw[..plen]);
    let forged_sig = BytesN::from_array(&env, &sign_pq(&wrong_sk, &raw[..plen]));

    client.pq_emergency_freeze(&0, &0, &true, &forged_sig);
}
