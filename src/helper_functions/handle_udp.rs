use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use nfq::Verdict;
use pnet::packet::{Packet, udp::UdpPacket};
use hkdf::Hkdf;
use rand::Rng;
use sha2::{Sha256};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::cipher::generic_array::GenericArray; 
use std::net::Ipv4Addr;
use pnet_transport::TransportSender;

use crate::helper_functions::send_udp_packet;
use crate::helper_functions::{send_udp_packet::send_fake_udp, create_payload::{make_payload}};

const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

pub async fn handle_udp (
    udp_packet: UdpPacket<'_>, 
    content: &[String],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    tx: &mut TransportSender,
) -> Result<Verdict, Box<dyn std::error::Error + Send + Sync>>{
    // Get payload for future work
    let payload = udp_packet.payload();
    let dst_port = udp_packet.get_destination();

    let is_discord_discovery = payload.len() == 74 && payload.starts_with(&[0x00, 0x01, 0x00, 0x46]);
    let is_stun = payload.len() >= 20 && payload.get(4..8) == Some(&[0x21, 0x12, 0xa4, 0x42]);

    if dst_port >= 1024  && (is_discord_discovery || is_stun) {
        let mut fake_payload = Vec::new();

        let random_num = rand::thread_rng().gen_range(100..500);
        let mut random_bytes = vec![0u8; random_num];
        rand::thread_rng().fill(&mut random_bytes[..]);

        fake_payload.extend_from_slice(&random_bytes);

        if let Err(err) = send_fake_udp(
            &fake_payload, 
            src_ip, 
            udp_packet.get_source(), 
            dst_ip, 
            udp_packet.get_destination(), 
            tx,
            0,
            12
        ) {
            println!("[INFO] {err}");
        } else {
            println!("[INFO] Packet was send! well I believe...")
        };

        let random_num = rand::thread_rng().gen_range(50..300);
        let mut random_bytes = vec![0u8; random_num];
        rand::thread_rng().fill(&mut random_bytes[..]);

        let mut new_discord_payload = payload.to_vec();
        new_discord_payload.extend_from_slice(&random_bytes);      

        send_udp_packet::send_fake_udp(
            &new_discord_payload, 
            src_ip, 
            udp_packet.get_source(), 
            dst_ip, 
            dst_port, 
            tx, 
            82,
            64
        )?;
        
        return Ok(Verdict::Drop);
    }

    // If that's isn't https 
    // or if payload of packet less than 1200 
    // (and payload QUIC Initial MUST BE more than 1200)
    // That just skip this packet.
    if udp_packet.get_destination() != 443 || payload.len() < 1200 {
        return Ok(Verdict::Accept);
    }

    let first = payload[0];

    // The most interesting part of check.
    // 0xC0 = 1100 0000
    // And first bit (well 7 for computer) 
    // in QUIC Initial must be equal 1
    // 1 means what it is long header
    // Second bit (and 6 for computer)
    // just should be 1 otherwise packet 
    // will be considered invalid
    let is_long_header = (first & 0xC0) == 0xC0;

    // 0x30 = 0011 0000
    // That is 3 and 4 bit 
    // (for computer 4 and 5)
    // must be equal 0 and 0 so we compare
    // our bit with 00 (0x00 = 0000 0000)
    let is_initial = (first & 0x30) == 0x00; 

    // Just get version 
    let is_v1 = payload[1..5] == [0, 0, 0, 1];

    // If everythink is true ===> That is QUIC Initial packet
    if is_initial && is_long_header && is_v1 {
        if let Ok(payload1) = make_payload(content) {
            if let Err(_) = send_fake_udp(
                &payload1, 
                src_ip, 
                udp_packet.get_source(), 
                dst_ip, 
                udp_packet.get_destination(), 
                tx,
                0,
                12
            ) {
                // Maybe later I will create somethink for logs
            };
        };
        
        // DCID - Destination Connection ID
        let dcid_len = payload[5] as usize;

        let dcid_end = 6 + dcid_len;

        let Some(dcid) = payload.get(6..dcid_end) else {
            return Ok(Verdict::Accept);
        };

        let Some(&scid_len) = payload.get(dcid_end) else {
            return Ok(Verdict::Accept);
        };

        let scid_end = dcid_end + 1 + scid_len as usize;

        // Check token: 
        // Token - this is data for check (this check need for server)
        // That is if connect to server is first then token will equal 0
        // If that's not first check then this packet is QUIC Initial (we skip it)
        let Some(_) = payload.get(scid_end) else {
            return Ok(Verdict::Accept);
        };
        
        // I remover check because server somewhere force to resend packet with token != 0

        let token_end = scid_end + 1;

        // It's first and second byte of encrypted length
        let Some(&a) = payload.get(token_end) else {
            return Ok(Verdict::Accept);
        };

        // TODO: Add another check
        let mut length: usize;
        let (number_of_bytes, num) = if a < 64 {
            (1, 0)
        }else if a > 63 && a < 128 {
            (2, 64)
        }else if a > 127 && a < 192 {
            (4, 128)
        } else if a > 191 {
            (8,192)
        } else {
            return Ok(Verdict::Accept);    
        };
        if payload.len() < token_end + number_of_bytes {
            return Ok(Verdict::Accept);
        }

        length = a as usize - num;  
        for i in 1..number_of_bytes {
            length = length * 256 + payload[token_end + i] as usize;
        };

        let pn_offset = token_end + number_of_bytes;

        // This is 32 bytes of data. This data we get from DCID and salt. 
        // From this data we will get 3 another keys:
        //
        // 1) Encrypted key (16 bytes). It's real key. Via this key  we 
        // could decipher encrypted data after header
        //
        // 2) IV (Initialization Vector - 12 bytes). It's a number that mixed in
        // to encrypted key. Why? Because it's help to defend from one dangerous 
        // type of attack - attack by repetition
        // 
        // 3) Header security key (16 bytes). Just key for decode some 
        // parts of code.
        let client_secret = client_secret(dcid)?;

        let hk = Hkdf::<Sha256>::from_prk(&client_secret).map_err(|_| "from prk falled")?;

        let mut client_key = [0u8; 16];
        get_from_hk(&hk, "quic key", &mut client_key)?;

        let mut iv = [0u8; 12];
        get_from_hk(&hk, "quic iv", &mut iv)?;

        let mut hp = [0u8; 16];
        get_from_hk(&hk, "quic hp", &mut hp)?;

        if payload.len() < pn_offset + 20{
            return Ok(Verdict::Accept);
        }
 
        let sample_start = pn_offset + 4;
        let sample_end = sample_start + 16;
        let sample = &payload[sample_start..sample_end];

        let cipher = Aes128::new(GenericArray::from_slice(&hp));
        let mut block = GenericArray::clone_from_slice(&sample);
        cipher.encrypt_block(&mut block);

        let mask: [u8; 5] = block[0..5].try_into()?;

        let mut first_byte = payload[0];

        // Let first byte of packet will be equal 11000111
        // And mask[0] will be equal 01010111
        // 0x0f = 00001111. 
        // Now apply bitwise-AND to the mask and 0x0f:
        //   00001111
        // & 01010111
        // ----------
        //   00000111
        //
        // Next step: XOR (^)
        //
        //   00000111
        //  ^11000111
        //  ---------
        //   11000000
        //
        // Bits of 11000000:
        //   bit 7     = 1  -> long header
        //   bit 6     = 1  -> fixed bit
        //   bits 5,4  = 00 -> packet type = Initial
        //   bits 3,2  = 00 -> reserved bits (must be 00)
        //   bits 1,0  = 00 -> pn_len = 1 byte
        //
        // So this is right!
        first_byte = first_byte ^ (mask[0] & 0x0f);
	    let pn_len = ((first_byte & 0x03) + 1) as usize;

	    let mut packet_number: u64 = 0;
	    for i in 0..pn_len {
		    let b = payload[pn_offset + i] ^ mask[i + 1];
		    packet_number = packet_number << 8 | b as u64;
	    }

        let mut nonce = iv;
        let pn_bytes = packet_number.to_be_bytes();
        for i in 0..8 {
           nonce[12 - 8 + i] ^= pn_bytes[i];
        }

        // AAD - clean header. without encrypted piece of code.
        let mut aad = payload[..pn_offset + pn_len].to_vec();
        // First byte is already decrypted
        aad[0] = first_byte;
        for i in 0..pn_len {
            aad[pn_offset + i] = payload[pn_offset + i] ^ mask[1 + i];
        }

        // The body - everythink what aften PN
        let ciphertext = &payload[pn_offset + pn_len..];

        // Last 16 bytes of ciphertext - AEAD. So Body MUST BE MORE that 16
        if ciphertext.len() < 16 {
            return Ok(Verdict::Accept)
        }

        let cipher = Aes128Gcm::new_from_slice(&client_key)
            .map_err(|_|"Bad key length")?;

        let decrypted_data = match cipher.decrypt(
            GenericArray::from_slice(&nonce), 
            Payload {msg: ciphertext, aad: &aad}
        ) {
            Ok(dd) => dd,
            Err(_) => return Ok(Verdict::Accept)
        };

        let mut offset = 0;
        while offset < decrypted_data.len() {
            let b = decrypted_data[offset];
            offset += 1;

            if b == 0x00 {
                // This is PADDING - skip byte
                continue;
            } 

            if b == 0x06 {
                // CRYPTO - here is SNI
                //  TODO!
            }
        }

    }

    Ok(Verdict::Accept)
}

pub fn client_secret(dcid: &[u8]) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>>{
    let hk = Hkdf::<Sha256>::new(Some(&INITIAL_SALT), dcid);

    let mut out = [0u8; 32];

    get_from_hk(&hk, "client in", &mut out)?;

    Ok(out)
}

pub fn get_from_hk(
    hk: &Hkdf<Sha256>,   
    string: &str, 
    out: &mut [u8]
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let label = format!("tls13 {}", string);

    let mut info = Vec::new();
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(label.len() as u8);
    info.extend_from_slice(label.as_bytes());
    info.push(0x00);

    hk.expand(&info, out).map_err(|_| "hkdf expand failed")?;

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn rfc9001_client_initial_secret() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let secret = client_secret(&dcid).unwrap();
        assert_eq!(
            hex::encode(secret), 
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
    }
}