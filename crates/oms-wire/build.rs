//! Generates the Rust types of the wire protocol from its Protobuf schema.

#![forbid(unsafe_code)]

const SCHEMA: &str = "proto/oms_rpc_v1.proto";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed={SCHEMA}");
    prost_build::Config::new()
        .protoc_executable(protoc_bin_vendored::protoc_bin_path()?)
        .compile_protos(&[SCHEMA], &["proto"])?;
    Ok(())
}
