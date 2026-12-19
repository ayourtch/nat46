FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      autoconf automake libtool \
      bison flex gawk \
      gettext gettext-base \
      libncurses-dev libssl-dev zlib1g-dev libelf-dev \
      python3 python3-setuptools python3-dev \
      rsync unzip zip file patch \
      xz-utils zstd gzip \
      git ca-certificates curl wget \
      bc cpio device-tree-compiler \
      help2man texinfo pkg-config \
      perl locales \
      openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
