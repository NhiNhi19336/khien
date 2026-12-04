# Lab cô lập cho khien: build tĩnh rồi chạy trong ảnh tối giản.
# Hai tầng: tầng build có toolchain Rust, tầng chạy chỉ có nhị phân + vài công
# cụ cần cho mẫu hành vi (sh, sleep). Không có trình biên dịch ở tầng chạy.

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY rules ./rules
COPY src ./src
# Build tĩnh với musl để nhị phân chạy được trên ảnh trống.
RUN rustup target add x86_64-unknown-linux-musl \
 && apt-get update && apt-get install -y --no-install-recommends musl-tools \
 && cargo build --release --target x86_64-unknown-linux-musl \
 && cargo test --release --target x86_64-unknown-linux-musl

FROM debian:bookworm-slim AS lab
# Mẫu hành vi cần /bin/sh và sleep; cả hai đã có sẵn trong debian-slim.
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/khien /usr/local/bin/khien
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/khien-bench /usr/local/bin/khien-bench
# khien-redteam có thêm (detonation/honeytoken/honeypot/execgate). execgate cần
# CAP_SYS_ADMIN nên sẽ tự bỏ qua khi chạy với user thường; chạy thủ công nếu cần.
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/khien-redteam /usr/local/bin/khien-redteam
# Người dùng không phải root: khien không cần quyền root để quét hay chặn tiến
# trình của chính nhóm mình.
RUN useradd -m blue
USER blue
WORKDIR /home/blue
ENTRYPOINT ["khien-bench"]
