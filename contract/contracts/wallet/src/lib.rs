#![no_std]

#[cfg(test)]
extern crate std;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Bytes, BytesN, Env, String, Vec,
};

const MAX_CLIENT_DATA: u32 = 4096;
const MAX_CREDENTIAL_ID: u32 = 128;
const AUTHENTICATOR_DATA_LEN: u32 = 37;
const MAX_DER_SIGNATURE: u32 = 72;

#[contracttype]
#[derive(Clone)]
pub struct WebAuthnSignature {
    pub credential_id: Bytes,
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: Bytes,
}

#[contracttype]
pub enum DataKey {
    PublicKey(Bytes),
    SignCount(Bytes),
    RpIdHash,
    Origin,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    InvalidSignature = 1,
    ReplayDetected = 2,
    UnknownCredential = 3,
    MalformedAuthenticatorData = 4,
    InvalidClientData = 5,
    InvalidChallenge = 6,
    InvalidOrigin = 7,
    InvalidCredentialKey = 8,
    MalformedDerSignature = 9,
    MissingAuthorizationContext = 10,
}

#[contract]
pub struct WebAuthnAccount;

#[contractimpl]
impl WebAuthnAccount {
    pub fn __constructor(
        env: Env,
        credential_id: Bytes,
        public_key: BytesN<65>,
        rp_id_hash: BytesN<32>,
        origin: String,
    ) {
        initialize_state(&env, credential_id, public_key, rp_id_hash, origin);
    }

    pub fn register_credential(env: Env, credential_id: Bytes, public_key: BytesN<65>) {
        env.current_contract_address().require_auth();
        if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID {
            panic!("credential id must not be empty");
        }
        env.storage()
            .persistent()
            .set(&DataKey::PublicKey(credential_id.clone()), &public_key);
        env.storage()
            .persistent()
            .set(&DataKey::SignCount(credential_id), &0u32);
    }
}

fn initialize_state(
    env: &Env,
    credential_id: Bytes,
    public_key: BytesN<65>,
    rp_id_hash: BytesN<32>,
    origin: String,
) {
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID {
        panic!("credential id must not be empty");
    }
    env.storage()
        .instance()
        .set(&DataKey::RpIdHash, &rp_id_hash);
    env.storage().instance().set(&DataKey::Origin, &origin);
    env.storage()
        .persistent()
        .set(&DataKey::PublicKey(credential_id.clone()), &public_key);
    env.storage()
        .persistent()
        .set(&DataKey::SignCount(credential_id), &0u32);
}

#[contractimpl]
impl CustomAccountInterface for WebAuthnAccount {
    type Signature = WebAuthnSignature;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: WebAuthnSignature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        if auth_contexts.is_empty() {
            return Err(Error::MissingAuthorizationContext);
        }
        if signatures.authenticator_data.len() != AUTHENTICATOR_DATA_LEN {
            return Err(Error::MalformedAuthenticatorData);
        }
        if signatures.client_data_json.len() > MAX_CLIENT_DATA {
            return Err(Error::InvalidClientData);
        }
        if signatures.signature.len() > MAX_DER_SIGNATURE {
            return Err(Error::MalformedDerSignature);
        }
        if signatures.credential_id.is_empty() || signatures.credential_id.len() > MAX_CREDENTIAL_ID
        {
            return Err(Error::UnknownCredential);
        }

        let stored_key: BytesN<65> = env
            .storage()
            .persistent()
            .get(&DataKey::PublicKey(signatures.credential_id.clone()))
            .ok_or(Error::UnknownCredential)?;
        if stored_key.get(0) != Some(0x04) {
            return Err(Error::InvalidCredentialKey);
        }
        let authenticator_data = parse_authenticator_data(&env, &signatures.authenticator_data)?;
        let expected_rp_id_hash: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::RpIdHash)
            .ok_or(Error::MalformedAuthenticatorData)?;
        if authenticator_data.rp_id_hash != expected_rp_id_hash {
            return Err(Error::MalformedAuthenticatorData);
        }
        if authenticator_data.flags & 0x05 != 0x05 {
            return Err(Error::MalformedAuthenticatorData);
        }

        let previous_count: u32 = env
            .storage()
            .persistent()
            .get(&DataKey::SignCount(signatures.credential_id.clone()))
            .unwrap_or(0);
        if authenticator_data.sign_count <= previous_count {
            return Err(Error::ReplayDetected);
        }

        let parsed_client_data = parse_client_data(&env, &signatures.client_data_json)?;
        if parsed_client_data.kind != Bytes::from_slice(&env, b"webauthn.get") {
            return Err(Error::InvalidClientData);
        }
        let expected_challenge = base64url_encode(&env, &signature_payload.to_bytes());
        if parsed_client_data.challenge != expected_challenge {
            return Err(Error::InvalidChallenge);
        }
        let expected_origin: String = env
            .storage()
            .instance()
            .get(&DataKey::Origin)
            .ok_or(Error::InvalidOrigin)?;
        if parsed_client_data.origin != expected_origin.to_bytes() {
            return Err(Error::InvalidOrigin);
        }

        let raw_signature = parse_der_signature(&env, &signatures.signature)?;
        let client_data_hash = env.crypto().sha256(&signatures.client_data_json);
        let mut signed_data = Bytes::new(&env);
        signed_data.append(&signatures.authenticator_data);
        signed_data.append(&Bytes::from(client_data_hash));
        let assertion_hash = env.crypto().sha256(&signed_data);

        // The SDK v26 host verifier rejects invalid mathematical signatures by
        // aborting the invocation; malformed signatures are rejected above.
        env.crypto()
            .secp256r1_verify(&stored_key, &assertion_hash, &raw_signature);

        env.storage().persistent().set(
            &DataKey::SignCount(signatures.credential_id),
            &authenticator_data.sign_count,
        );
        Ok(())
    }
}

struct AuthenticatorData {
    rp_id_hash: BytesN<32>,
    flags: u8,
    sign_count: u32,
}

struct ParsedClientData {
    kind: Bytes,
    challenge: Bytes,
    origin: Bytes,
}

fn parse_authenticator_data(env: &Env, data: &Bytes) -> Result<AuthenticatorData, Error> {
    let rp_id_hash = BytesN::from_array(
        env,
        &[
            data.get_unchecked(0),
            data.get_unchecked(1),
            data.get_unchecked(2),
            data.get_unchecked(3),
            data.get_unchecked(4),
            data.get_unchecked(5),
            data.get_unchecked(6),
            data.get_unchecked(7),
            data.get_unchecked(8),
            data.get_unchecked(9),
            data.get_unchecked(10),
            data.get_unchecked(11),
            data.get_unchecked(12),
            data.get_unchecked(13),
            data.get_unchecked(14),
            data.get_unchecked(15),
            data.get_unchecked(16),
            data.get_unchecked(17),
            data.get_unchecked(18),
            data.get_unchecked(19),
            data.get_unchecked(20),
            data.get_unchecked(21),
            data.get_unchecked(22),
            data.get_unchecked(23),
            data.get_unchecked(24),
            data.get_unchecked(25),
            data.get_unchecked(26),
            data.get_unchecked(27),
            data.get_unchecked(28),
            data.get_unchecked(29),
            data.get_unchecked(30),
            data.get_unchecked(31),
        ],
    );
    let sign_count = ((data.get_unchecked(33) as u32) << 24)
        | ((data.get_unchecked(34) as u32) << 16)
        | ((data.get_unchecked(35) as u32) << 8)
        | data.get_unchecked(36) as u32;
    Ok(AuthenticatorData {
        rp_id_hash,
        flags: data.get_unchecked(32),
        sign_count,
    })
}

fn parse_client_data(env: &Env, data: &Bytes) -> Result<ParsedClientData, Error> {
    let mut position = 0u32;
    skip_whitespace(data, &mut position);
    expect_byte(data, &mut position, b'{')?;
    let mut kind = None;
    let mut challenge = None;
    let mut origin = None;
    loop {
        skip_whitespace(data, &mut position);
        if data.get(position) == Some(b'}') {
            position += 1;
            break;
        }
        let (key_start, key_end) = parse_json_string(data, &mut position)?;
        skip_whitespace(data, &mut position);
        expect_byte(data, &mut position, b':')?;
        skip_whitespace(data, &mut position);
        let value = if data.get(position) == Some(b'"') {
            let (value_start, value_end) = parse_json_string(data, &mut position)?;
            Some(data.slice(value_start..value_end))
        } else {
            parse_json_literal(data, &mut position)?;
            None
        };
        let key = data.slice(key_start..key_end);
        if key == Bytes::from_slice(env, b"type") {
            if kind
                .replace(value.ok_or(Error::InvalidClientData)?)
                .is_some()
            {
                return Err(Error::InvalidClientData);
            }
        } else if key == Bytes::from_slice(env, b"challenge") {
            if challenge
                .replace(value.ok_or(Error::InvalidClientData)?)
                .is_some()
            {
                return Err(Error::InvalidClientData);
            }
        } else if key == Bytes::from_slice(env, b"origin")
            && origin
                .replace(value.ok_or(Error::InvalidClientData)?)
                .is_some()
        {
            return Err(Error::InvalidClientData);
        }
        skip_whitespace(data, &mut position);
        match data.get(position) {
            Some(b',') => position += 1,
            Some(b'}') => {
                position += 1;
                break;
            }
            _ => return Err(Error::InvalidClientData),
        }
    }
    skip_whitespace(data, &mut position);
    if position != data.len() {
        return Err(Error::InvalidClientData);
    }
    Ok(ParsedClientData {
        kind: kind.ok_or(Error::InvalidClientData)?,
        challenge: challenge.ok_or(Error::InvalidClientData)?,
        origin: origin.ok_or(Error::InvalidClientData)?,
    })
}

fn parse_json_string(data: &Bytes, position: &mut u32) -> Result<(u32, u32), Error> {
    expect_byte(data, position, b'"')?;
    let start = *position;
    while let Some(byte) = data.get(*position) {
        if byte == b'"' {
            let end = *position;
            *position += 1;
            return Ok((start, end));
        }
        if byte == b'\\' || byte < 0x20 {
            return Err(Error::InvalidClientData);
        }
        *position += 1;
    }
    Err(Error::InvalidClientData)
}

fn skip_whitespace(data: &Bytes, position: &mut u32) {
    while matches!(data.get(*position), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        *position += 1;
    }
}

fn expect_byte(data: &Bytes, position: &mut u32, expected: u8) -> Result<(), Error> {
    if data.get(*position) != Some(expected) {
        return Err(Error::InvalidClientData);
    }
    *position += 1;
    Ok(())
}

fn parse_json_literal(data: &Bytes, position: &mut u32) -> Result<(), Error> {
    let literals = [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()];
    for literal in literals {
        let literal_length = literal.len() as u32;
        if *position + literal_length <= data.len()
            && data.slice(*position..*position + literal_length)
                == Bytes::from_slice(data.env(), literal)
        {
            *position += literal_length;
            return Ok(());
        }
    }
    Err(Error::InvalidClientData)
}

fn parse_der_signature(env: &Env, der: &Bytes) -> Result<BytesN<64>, Error> {
    if der.len() < 8 || der.get(0) != Some(0x30) {
        return Err(Error::MalformedDerSignature);
    }
    let sequence_length = der.get(1).ok_or(Error::MalformedDerSignature)? as u32;
    if sequence_length + 2 != der.len() || sequence_length >= 128 {
        return Err(Error::MalformedDerSignature);
    }
    let (r, next) = parse_der_integer(der, 2)?;
    let (s, end) = parse_der_integer(der, next)?;
    if end != der.len() {
        return Err(Error::MalformedDerSignature);
    }
    let mut raw = [0u8; 64];
    copy_integer(&mut raw[0..32], &r);
    copy_integer(&mut raw[32..64], &s);
    Ok(BytesN::from_array(env, &raw))
}

fn parse_der_integer(data: &Bytes, position: u32) -> Result<(Bytes, u32), Error> {
    if data.get(position) != Some(0x02) {
        return Err(Error::MalformedDerSignature);
    }
    let length = data.get(position + 1).ok_or(Error::MalformedDerSignature)? as u32;
    if length == 0 || length > 33 || position + 2 + length > data.len() {
        return Err(Error::MalformedDerSignature);
    }
    let value = data.slice(position + 2..position + 2 + length);
    if value.get(0) == Some(0) {
        if length == 1 || value.get(1).unwrap_or(0) < 0x80 {
            return Err(Error::MalformedDerSignature);
        }
        return Ok((
            data.slice(position + 3..position + 2 + length),
            position + 2 + length,
        ));
    }
    if value.get(0).unwrap_or(0) & 0x80 != 0 || length > 32 {
        return Err(Error::MalformedDerSignature);
    }
    Ok((value, position + 2 + length))
}

fn copy_integer(destination: &mut [u8], value: &Bytes) {
    let offset = destination.len() - value.len() as usize;
    for index in 0..value.len() as usize {
        destination[offset + index] = value.get_unchecked(index as u32);
    }
}

fn base64url_encode(env: &Env, data: &BytesN<32>) -> Bytes {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let input = data.to_array();
    let mut output = [0u8; 43];
    let mut output_index = 0usize;
    let mut input_index = 0usize;
    while input_index < input.len() {
        let first = input[input_index] as u32;
        let second = if input_index + 1 < input.len() {
            input[input_index + 1] as u32
        } else {
            0
        };
        let third = if input_index + 2 < input.len() {
            input[input_index + 2] as u32
        } else {
            0
        };
        output[output_index] = ALPHABET[(first >> 2) as usize];
        output[output_index + 1] = ALPHABET[((first << 4 | second >> 4) & 0x3f) as usize];
        if input_index + 1 < input.len() {
            output[output_index + 2] = ALPHABET[((second << 2 | third >> 6) & 0x3f) as usize];
        }
        if input_index + 2 < input.len() {
            output[output_index + 3] = ALPHABET[(third & 0x3f) as usize];
        }
        output_index += if input_index + 2 < input.len() {
            4
        } else if input_index + 1 < input.len() {
            3
        } else {
            2
        };
        input_index += 3;
    }
    Bytes::from_slice(env, &output[..output_index])
}

#[cfg(test)]
mod test {
    use super::*;
    use p256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
    use soroban_sdk::{auth::ContractContext, testutils::Address as _, Address, Symbol};

    #[contract]
    pub struct TestContract;

    fn account_signature(
        env: &Env,
        signing_key: &SigningKey,
        payload: &Hash<32>,
        sign_count: u32,
    ) -> WebAuthnSignature {
        let rp_id_hash = [7u8; 32];
        let challenge = base64url_encode(env, &payload.to_bytes());
        let mut client_data =
            Bytes::from_slice(env, b"{\"type\":\"webauthn.get\",\"challenge\":\"");
        client_data.append(&challenge);
        client_data.append(&Bytes::from_slice(
            env,
            b"\",\"origin\":\"https://example.test\"}",
        ));
        let mut authenticator_data = Bytes::from_array(env, &rp_id_hash);
        authenticator_data.push_back(0x05);
        authenticator_data.push_back((sign_count >> 24) as u8);
        authenticator_data.push_back((sign_count >> 16) as u8);
        authenticator_data.push_back((sign_count >> 8) as u8);
        authenticator_data.push_back(sign_count as u8);
        let client_data_hash = env.crypto().sha256(&client_data);
        let mut signed_data = authenticator_data.clone();
        signed_data.append(&Bytes::from(client_data_hash));
        let assertion_hash = env.crypto().sha256(&signed_data);
        let signature: p256::ecdsa::Signature = signing_key
            .sign_prehash(&assertion_hash.to_array())
            .unwrap();
        let signature = signature.normalize_s().unwrap_or(signature);
        WebAuthnSignature {
            credential_id: Bytes::from_slice(env, b"credential"),
            authenticator_data,
            client_data_json: client_data,
            signature: Bytes::from_slice(env, signature.to_der().as_bytes()),
        }
    }

    fn setup(env: &Env) -> (SigningKey, Hash<32>, Address) {
        let signing_key = SigningKey::from_bytes((&[1u8; 32]).into()).unwrap();
        let payload = env.crypto().sha256(&Bytes::from_slice(env, b"payload"));
        let public_key = signing_key.verifying_key().to_encoded_point(false);
        let mut public_key_array = [0u8; 65];
        public_key_array.copy_from_slice(public_key.as_bytes());
        let account = env.register(TestContract, ());
        env.as_contract(&account, || {
            initialize_state(
                env,
                Bytes::from_slice(env, b"credential"),
                BytesN::from_array(env, &public_key_array),
                BytesN::from_array(env, &[7u8; 32]),
                String::from_str(env, "https://example.test"),
            );
        });
        (signing_key, payload, account)
    }

    fn contexts(env: &Env) -> Vec<Context> {
        Vec::from_array(
            env,
            [Context::Contract(ContractContext {
                contract: Address::generate(env),
                fn_name: Symbol::new(env, "run"),
                args: Vec::new(env),
            })],
        )
    }

    #[test]
    fn valid_assertion_succeeds_and_advances_counter() {
        let env = Env::default();
        let (signing_key, payload, account) = setup(&env);
        let signature = account_signature(&env, &signing_key, &payload, 1);
        let mut budget = env.cost_estimate().budget();
        budget.reset_tracker();
        let result = env.as_contract(&account, || {
            WebAuthnAccount::__check_auth(env.clone(), payload, signature, contexts(&env))
        });
        assert_eq!(result, Ok(()));
        let cpu_instructions = budget.cpu_instruction_cost();
        std::println!("WebAuthn verification CPU instructions: {cpu_instructions}");
    }

    #[test]
    fn modified_challenge_is_rejected() {
        let env = Env::default();
        let (signing_key, payload, account) = setup(&env);
        let mut signature = account_signature(&env, &signing_key, &payload, 1);
        signature.client_data_json = Bytes::from_slice(&env, b"{\"type\":\"webauthn.get\",\"challenge\":\"bad\",\"origin\":\"https://example.test\"}");
        let result = env.as_contract(&account, || {
            WebAuthnAccount::__check_auth(env.clone(), payload, signature, contexts(&env))
        });
        assert_eq!(result, Err(Error::InvalidChallenge));
    }

    #[test]
    fn malformed_authenticator_data_is_rejected() {
        let env = Env::default();
        let (signing_key, payload, account) = setup(&env);
        let mut signature = account_signature(&env, &signing_key, &payload, 1);
        signature.authenticator_data = Bytes::from_slice(&env, &[0u8; 36]);
        let result = env.as_contract(&account, || {
            WebAuthnAccount::__check_auth(env.clone(), payload, signature, contexts(&env))
        });
        assert_eq!(result, Err(Error::MalformedAuthenticatorData));
    }

    #[test]
    fn malformed_der_is_rejected() {
        let env = Env::default();
        let (signing_key, payload, account) = setup(&env);
        let mut signature = account_signature(&env, &signing_key, &payload, 1);
        signature.signature = Bytes::from_slice(&env, &[0x30, 0x01, 0x00]);
        let result = env.as_contract(&account, || {
            WebAuthnAccount::__check_auth(env.clone(), payload, signature, contexts(&env))
        });
        assert_eq!(result, Err(Error::MalformedDerSignature));
    }

    #[test]
    #[should_panic(expected = "failed secp256r1 verification")]
    fn mathematically_invalid_signature_is_rejected_by_host() {
        let env = Env::default();
        let (signing_key, payload, account) = setup(&env);
        let mut signature = account_signature(&env, &signing_key, &payload, 1);
        let mut der = signature.signature.clone();
        let last_byte = der.len() - 1;
        der.set(last_byte, der.get_unchecked(last_byte) ^ 1);
        signature.signature = der;
        env.as_contract(&account, || {
            WebAuthnAccount::__check_auth(env.clone(), payload, signature, contexts(&env)).unwrap();
        });
    }

    #[test]
    fn replayed_counter_is_rejected() {
        let env = Env::default();
        let (signing_key, payload, account) = setup(&env);
        let first = account_signature(&env, &signing_key, &payload, 1);
        env.as_contract(&account, || {
            WebAuthnAccount::__check_auth(
                env.clone(),
                payload.clone(),
                first.clone(),
                contexts(&env),
            )
            .unwrap();
        });
        let result = env.as_contract(&account, || {
            WebAuthnAccount::__check_auth(env.clone(), payload, first, contexts(&env))
        });
        assert_eq!(result, Err(Error::ReplayDetected));
    }
}
