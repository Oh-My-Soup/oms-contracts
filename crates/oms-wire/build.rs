#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc_path = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", &protoc_path);
    println!("cargo:rerun-if-changed=proto/oms_rpc_v1.proto");

    let mut config = prost_build::Config::new();
    config.compile_protos(&["proto/oms_rpc_v1.proto"], &["proto"])?;
    Ok(())
}
