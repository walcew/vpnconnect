# Tudo o que monta o app do Windows no Linux: o Rust com os alvos MSVC, o cargo-xwin (o SDK do Windows),
# o gerador dos bindings C#, o SDK do .NET e o lld-link.
FROM rust:1-bookworm AS rust
RUN rustup target add aarch64-pc-windows-msvc x86_64-pc-windows-msvc
RUN cargo install --locked cargo-xwin --version 0.25.0
# A versão depois do "+" é a do UniFFI do rust/core/Cargo.toml: as duas mudam juntas.
RUN cargo install --locked --git https://github.com/NordSecurity/uniffi-bindgen-cs --tag v0.11.1+v0.31.0 uniffi-bindgen-cs

# A versão completa: o Native AOT cruzado depende de partes internas do SDK, e ele traz o ILCompiler e o runtime.
FROM mcr.microsoft.com/dotnet/sdk:10.0.405
# gcc: os build scripts do Rust. clang: o C e o assembly do ring, que o Helper usa; com o nome clang-cl, que o
# Ubuntu não cria, ele aceita as opções do cl.exe. librsvg2-bin e icoutils: o ícone. unzip: o Wintun. wixl e
# msitools: o MSI.
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev clang lld llvm librsvg2-bin icoutils unzip wixl msitools \
  && ln -s clang /usr/bin/clang-cl && rm -rf /var/lib/apt/lists/*
COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo/bin /usr/local/cargo/bin
ENV RUSTUP_HOME=/usr/local/rustup PATH="/usr/local/cargo/bin:$PATH" \
  CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/build/target \
  XWIN_CACHE_DIR=/cache/xwin XWIN_ACCEPT_LICENSE=1 \
  NUGET_PACKAGES=/cache/nuget DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
