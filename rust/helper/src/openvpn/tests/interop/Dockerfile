# O servidor openvpn da comunidade, compilado do tarball oficial, para os testes de `tests/interop.rs`. A
# versão, com o SHA-256 dela e um Alpine cujo OpenSSL ela aceita, sai das `STABLE` e `OLD` de lá.
ARG ALPINE
FROM alpine:${ALPINE}
ARG VERSION SHA256
# Sem o módulo do kernel (DCO): os pacotes passam pelo processo, que os registra no log.
RUN apk add --no-cache build-base linux-headers openssl-dev lzo-dev lz4-dev libcap-ng-dev \
  && wget -O /tmp/openvpn.tar.gz "https://build.openvpn.net/downloads/releases/openvpn-${VERSION}.tar.gz" \
  && echo "${SHA256}  /tmp/openvpn.tar.gz" | sha256sum -c - \
  && mkdir /tmp/openvpn && tar -xzf /tmp/openvpn.tar.gz -C /tmp/openvpn --strip-components=1 \
  && cd /tmp/openvpn && ./configure --disable-dco --disable-plugins && make -j"$(nproc)" && make install \
  && rm -r /tmp/openvpn /tmp/openvpn.tar.gz
# Para o `RELAY` dos testes por UDP.
RUN apk add --no-cache python3
# O teste manda pela stdin o script que grava a configuração e sobe o servidor. O fim dela, mesmo com o
# teste morto, encerra o shell e, com ele, o contêiner.
ENTRYPOINT ["sh"]
