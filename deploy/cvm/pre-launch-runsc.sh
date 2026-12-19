
# Souk: appended to Phala's script where SOUK_SANDBOX_PROVIDER=gvisor (lib.sh pre_launch_script).
# Registers gVisor's runsc with Docker. The rootfs is read-only on 0.6.1 but /etc is a writable
# overlay (ADR 0007 step 0).
RUNSC=/dstack/persistent/bin/runsc
RUNSC_SHA512=6df95d09363dbd9ee5d5c889c1549b457e1783b039ff60a8f9f16f8c94c774a2ca2eef5b1c370e36b863f6b0407b53ba3c69051c6ef051253843dabf89a6de4e
mkdir -p /dstack/persistent/bin /etc/docker
curl -fsSL --max-time 120 -o "$RUNSC.tmp" https://storage.googleapis.com/gvisor/releases/release/20260622/x86_64/runsc || exit 1
echo "$RUNSC_SHA512  $RUNSC.tmp" | sha512sum -c - || exit 1
chmod 755 "$RUNSC.tmp"
mv "$RUNSC.tmp" "$RUNSC"
jq --arg runsc "$RUNSC" '.runtimes.runsc = {path: $runsc, runtimeArgs: ["--host-uds=open"]}
    | .runtimes["runsc-hostnet"] = {path: $runsc, runtimeArgs: ["--network=host", "--host-uds=open"]}' \
    /etc/docker/daemon.json > /etc/docker/daemon.json.new
mv /etc/docker/daemon.json.new /etc/docker/daemon.json
systemctl restart docker
echo "runsc registered: $("$RUNSC" --version | head -1); Docker runtimes $(docker info --format '{{json .Runtimes}}' | jq -c keys)"
