//! `coqui_peer::pem`: the block format the store writes, exported for method crates.

use coqui_peer::pem;

#[test]
fn a_pem_block_reads_back_with_its_headers() {
    let text = format!("Method: tls\n{}", pem::encode("CERTIFICATE", &[7; 100]));
    let block = pem::decode(&text).expect("a block");
    assert_eq!(block.headers, ["Method: tls"]);
    assert_eq!(block.label, "CERTIFICATE");
    assert_eq!(block.bytes, vec![7; 100]);
}
