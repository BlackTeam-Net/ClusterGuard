#!/bin/sh
set -eu
sh build.sh
mkdir -p build/test-classes
for store in build/test-tls.p12 build/test-untrusted.p12; do
  rm -f "$store"
  keytool -genkeypair -alias localhost -keyalg RSA -keysize 2048 -validity 2 \
    -dname "CN=localhost" -ext "SAN=dns:localhost" -storetype PKCS12 \
    -keystore "$store" -storepass testonly -keypass testonly -noprompt >/dev/null 2>&1 \
    || { echo "TLS test keystore creation failed" >&2; exit 1; }
done
find src/test/java -name '*.java' > build/test-sources
javac --release 25 --add-modules jdk.httpserver -cp build/classes -d build/test-classes @build/test-sources
java --add-modules jdk.httpserver -Djavax.net.ssl.trustStore=build/test-tls.p12 \
  -Djavax.net.ssl.trustStorePassword=testonly -cp build/classes:build/test-classes \
  net.blackteam.clusterguard.boundary.IntegrationTest
