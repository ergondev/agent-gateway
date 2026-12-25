//! Generates the gRPC Admin service from `server/proto/admin.proto`.
//!
//! `protox` is a protobuf compiler written in Rust, so the build needs no external `protoc`.

use std::error::Error;
use std::path::Path;

fn main() -> Result<(), Box<dyn Error>> {
    let proto_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let admin_proto = proto_dir.join("admin.proto");
    println!("cargo:rerun-if-changed={}", admin_proto.display());

    let descriptors = protox::compile([&admin_proto], [&proto_dir])?;
    tonic_prost_build::configure()
        // The generated client works over any gRPC transport, so the crate itself pulls in none.
        .build_transport(false)
        // `RotateAppTokenResponse` holds a plaintext token: `grpc::proto` writes its `Debug` by hand.
        .skip_debug(["agentgateway.admin.v1.RotateAppTokenResponse"])
        .compile_fds(descriptors)?;
    Ok(())
}
