//! 为模块映像或批量装载清单追加签名。
//!
//! 用法:
//!   signer <私钥.pem> <输入文件> <输出文件>
//!   signer manifest <私钥.pem> <输出清单> <载荷文件>...
//!
//! 两种模式都在输出末尾追加 64 字节 ECDSA (secp256r1) 签名 r‖s, 签名对象是签名
//! 之前的全部字节。摘要算法与 sittim 的 `attest::digest` 同为 SHA-256, 两侧不同步
//! 时验签必然失败。
//!
//! 清单布局: `magic "TABM" | count (u32, 小端) |
//! count × { len (u64, 小端), digest (32 字节) } | 64 字节签名`。
//! 每项的 digest 是其载荷文件的 SHA-256; sittim 按同一布局逐项比对。
//!
//! 私钥为 SEC1 格式的 PEM, 公钥由私钥推出并打印, 供与 sittim 的 `config.mk` 中
//! ATTEST_PUB_KEY 比对。

use std::fs;
use std::process::ExitCode;

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::SecretKey;
use sha2::{Digest, Sha256};

/// 签名的字节数, 即 r 与 s 两个 32 字节标量。
const SIG_LEN: usize = 64;

/// 清单的魔数, 即 ASCII 的 "TABM"。
const MANIFEST_MAGIC: &[u8; 4] = b"TABM";

/// 清单可描述的项数上界. 只受分区容量约束: 一项占 40 字节, 1024 项连同签名仍在
/// 一件 2 MiB 分区内. 一次提交实际可创建的成员数由固件按槽位与内存池余量判定,
/// 多于容量的提交在建立批次时即被拒绝.
const MAX_MANIFEST_ITEMS: usize = 1024;

/// 清单占一件 2 MiB 分区, 与固件的上界一致。
const MAX_MANIFEST_LEN: usize = 2 << 20;

fn main() -> ExitCode {
	match run() {
		Ok(()) => ExitCode::SUCCESS,
		Err(message) => {
			eprintln!("signer: {message}");
			ExitCode::FAILURE
		}
	}
}

fn run() -> Result<(), String> {
	let args: Vec<String> = std::env::args().collect();
	if args.len() >= 2 && args[1] == "manifest" {
		return sign_manifest(&args[2..]);
	}
	if args.len() >= 2 && args[1] == "manifest-repeat" {
		return sign_manifest_repeat(&args[2..]);
	}
	if args.len() != 4 {
		return Err(
			"usage: signer <private_key.pem> <input_file> <output_file>\n       \
			 signer manifest <private_key.pem> <output_manifest> <payload>..."
				.to_string(),
		);
	}

	let secret = load_key(&args[1])?;
	let input = fs::read(&args[2]).map_err(|err| format!("cannot read {}: {err}", args[2]))?;
	let signature = sign_blob(&secret, &input)?;

	let mut out = input;
	out.extend_from_slice(&signature);
	fs::write(&args[3], &out).map_err(|err| format!("cannot write {}: {err}", args[3]))?;

	print_public_key(&secret);
	Ok(())
}

/// 生成描述一组载荷的签名清单。
fn sign_manifest(args: &[String]) -> Result<(), String> {
	if args.len() < 3 {
		return Err(
			"usage: signer manifest <private_key.pem> <output_manifest> <payload>...".to_string(),
		);
	}
	if args.len() - 2 > MAX_MANIFEST_ITEMS {
		return Err(format!(
			"{} payloads given, at most {MAX_MANIFEST_ITEMS} fit in one batch",
			args.len() - 2
		));
	}

	let secret = load_key(&args[0])?;

	let mut manifest = Vec::new();
	manifest.extend_from_slice(MANIFEST_MAGIC);
	manifest.extend_from_slice(&((args.len() - 2) as u32).to_le_bytes());
	for path in &args[2..] {
		let payload = fs::read(path).map_err(|err| format!("cannot read {path}: {err}"))?;
		let digest = Sha256::digest(&payload);
		manifest.extend_from_slice(&(payload.len() as u64).to_le_bytes());
		manifest.extend_from_slice(&digest);
	}
	if manifest.len() + SIG_LEN > MAX_MANIFEST_LEN {
		return Err(format!(
			"manifest is {} bytes, at most {MAX_MANIFEST_LEN} fit in one partition",
			manifest.len() + SIG_LEN
		));
	}

	let signature = sign_blob(&secret, &manifest)?;
	manifest.extend_from_slice(&signature);
	fs::write(&args[1], &manifest).map_err(|err| format!("cannot write {}: {err}", args[1]))?;

	print_public_key(&secret);
	Ok(())
}

/// 生成描述同一载荷重复 count 次的签名清单。
///
/// 供批量可信应用按 3、10、100、1000 的规模提交; 每项的长度与摘要相同, 各成员
/// 仍各自核对并运行一份独立的飞地。
fn sign_manifest_repeat(args: &[String]) -> Result<(), String> {
	if args.len() != 4 {
		return Err(
			"usage: signer manifest-repeat <private_key.pem> <output_manifest> \
			 <count> <payload>"
				.to_string(),
		);
	}
	let count: usize = args[2]
		.parse()
		.map_err(|_| format!("{} is not a count", args[2]))?;
	if count == 0 || count > MAX_MANIFEST_ITEMS {
		return Err(format!("{count} items given, at most {MAX_MANIFEST_ITEMS}"));
	}

	let secret = load_key(&args[0])?;
	let payload = fs::read(&args[3]).map_err(|err| format!("cannot read {}: {err}", args[3]))?;
	let digest = Sha256::digest(&payload);

	let mut manifest = Vec::new();
	manifest.extend_from_slice(MANIFEST_MAGIC);
	manifest.extend_from_slice(&(count as u32).to_le_bytes());
	for _ in 0..count {
		manifest.extend_from_slice(&(payload.len() as u64).to_le_bytes());
		manifest.extend_from_slice(&digest);
	}
	if manifest.len() + SIG_LEN > MAX_MANIFEST_LEN {
		return Err(format!(
			"manifest is {} bytes, at most {MAX_MANIFEST_LEN} fit in one partition",
			manifest.len() + SIG_LEN
		));
	}

	let signature = sign_blob(&secret, &manifest)?;
	manifest.extend_from_slice(&signature);
	fs::write(&args[1], &manifest).map_err(|err| format!("cannot write {}: {err}", args[1]))?;

	print_public_key(&secret);
	Ok(())
}

/// 读取 SEC1 PEM 私钥。
fn load_key(path: &str) -> Result<SecretKey, String> {
	let pem = fs::read_to_string(path).map_err(|err| format!("cannot read {path}: {err}"))?;
	SecretKey::from_sec1_pem(&pem).map_err(|err| format!("cannot parse the private key: {err}"))
}

/// 对字节块签名并就地验证, 返回 64 字节的 r‖s。
///
/// 签名类型须显式给出: `SigningKey` 对定长 r‖s 与 DER 两种签名都实现了
/// `PrehashSigner`, 仅凭返回值的后续用法无法定下其类型。
fn sign_blob(secret: &SecretKey, data: &[u8]) -> Result<Vec<u8>, String> {
	let digest = Sha256::digest(data);
	let signer = SigningKey::from(secret);
	let signature: Signature = signer
		.sign_prehash(&digest)
		.map_err(|err| format!("cannot sign: {err}"))?;

	// 用本签名者对应的公钥验证刚产生的签名, 与 sittim 的 attest 模块同为
	// SHA-256 预哈希验证。
	if signer.verifying_key().verify_prehash(&digest, &signature).is_err() {
		return Err("the produced signature does not verify".to_string());
	}

	let signature_bytes = signature.to_bytes();
	if signature_bytes.len() != SIG_LEN {
		return Err(format!(
			"signature is {} bytes, expected {SIG_LEN}",
			signature_bytes.len()
		));
	}
	Ok(signature_bytes.to_vec())
}

/// 打印推得的公钥, 供与 sittim 的 ATTEST_PUB_KEY 比对。
fn print_public_key(secret: &SecretKey) {
	let public = secret.public_key().to_sec1_point(true);
	println!("public key: {}", hex(public.as_bytes()));
}

/// 把字节序列写作十六进制字符串。
fn hex(bytes: &[u8]) -> String {
	let mut out = String::with_capacity(bytes.len() * 2);
	for byte in bytes {
		out.push_str(&format!("{byte:02x}"));
	}
	out
}
