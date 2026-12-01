#!/usr/bin/env bash
set -euo pipefail
mkdir -p certs
keytool -genkeypair \
  -alias honeygrid \
  -keyalg RSA \
  -keysize 2048 \
  -storetype PKCS12 \
  -keystore certs/honeygrid.p12 \
  -validity 365 \
  -storepass honeygrid123 \
  -keypass honeygrid123 \
  -dname "CN=HoneyGrid-Lab, OU=LSI3-DAR, O=FSS-Sfax, L=Sfax, C=TN"
echo "Generated certs/honeygrid.p12 successfully."
