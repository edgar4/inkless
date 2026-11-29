#!/usr/bin/env bash
# Validates the committed fixture and a fresh end-to-end seal with the EU DSS
# demonstration webapp (ADR 0007). The development CAs publish no revocation
# data, so the DSS default policy is used with revocation availability lowered
# from FAIL to WARN; every other constraint is unchanged.
set -euo pipefail

DSS_VERSION=6.5.1
DSS_COMMIT=3c79488771671220542267129a9419586832ad55
IMAGE=inkless-dss:$DSS_VERSION
NAME=inkless-dss
PORT=${DSS_PORT:-18090}
GO=${GO:-go}
work=tmp/dss

rm -rf "$work"
mkdir -p "$work/trust"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
	docker build -t "$IMAGE" "https://github.com/esig/dss-demonstrations.git#$DSS_COMMIT"
fi

"$GO" run ./examples/e2e -out "$work/e2e"
cp testdata/fixture/final.pdf "$work/fixture.pdf"
cp "$work/e2e/final.pdf" "$work/e2e.pdf"
cp testdata/fixture/seal-ca.pem "$work/trust/fixture-seal.pem"
cp testdata/fixture/tsa-ca.pem "$work/trust/fixture-tsa.pem"
cp "$work/e2e/seal-ca.pem" "$work/trust/e2e-seal.pem"
cp "$work/e2e/tsa-ca.pem" "$work/trust/e2e-tsa.pem"

docker run --rm -v "$PWD/$work:/w" --entrypoint sh "$IMAGE" -c '
	set -e
	for f in /w/trust/*.pem; do
		keytool -importcert -noprompt -storetype PKCS12 -keystore /w/trust.p12 -storepass synthetic -alias "$(basename "$f" .pem)" -file "$f" >/dev/null 2>&1
	done
	cd /tmp
	jar xf /usr/local/tomcat/webapps/ROOT.war WEB-INF/lib/dss-policy-jaxb-'"$DSS_VERSION"'.jar
	jar xf WEB-INF/lib/dss-policy-jaxb-'"$DSS_VERSION"'.jar policy/constraint.xml
	sed "s#<RevocationDataAvailable Level=\"FAIL\" />#<RevocationDataAvailable Level=\"WARN\" />#" policy/constraint.xml >/w/policy.xml'

docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8080" \
	-v "$PWD/$work/trust.p12:/usr/local/tomcat/lib/inkless-trust.p12:ro" \
	-e CATALINA_OPTS="-Dtrusted.source.keystore.type=PKCS12 -Dtrusted.source.keystore.filename=inkless-trust.p12 -Dtrusted.source.keystore.password=synthetic" \
	"$IMAGE" >/dev/null
for _ in $(seq 120); do
	curl -sf -o /dev/null "http://127.0.0.1:$PORT/" && break
	sleep 5
done

policy=$(base64 <"$work/policy.xml" | tr -d '\n')
status=0
for name in fixture e2e; do
	jq -n --arg pdf "$(base64 <"$work/$name.pdf" | tr -d '\n')" --arg policy "$policy" \
		'{signedDocument: {bytes: $pdf, name: "final.pdf"}, policy: {bytes: $policy, name: "policy.xml"}, tokenExtractionStrategy: "NONE"}' \
		| curl -sf -H 'Content-Type: application/json' --data-binary @- \
			"http://127.0.0.1:$PORT/services/rest/validation/validateSignature" >"$work/$name.json"
	jq -r --arg name "$name" '.SimpleReport.signatureOrTimestampOrEvidenceRecord[].Signature
		| "\($name): \(.Indication) \(.SignatureFormat), timestamps: \([.Timestamps.Timestamp[].Indication] | join(" "))"' "$work/$name.json"
	jq -e '.SimpleReport.signatureOrTimestampOrEvidenceRecord
		| length == 1 and (.[0].Signature
			| .Indication == "TOTAL_PASSED" and .SignatureFormat == "PAdES-BASELINE-T"
			and (.Timestamps.Timestamp | length > 0 and all(.Indication == "PASSED")))' "$work/$name.json" >/dev/null || status=1
done
exit $status
