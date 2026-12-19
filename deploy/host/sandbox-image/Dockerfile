# Standalone gVisor sandbox image built strictly from archived Souk code.
FROM docker.io/library/python@sha256:28f3e17f00313df8346ed0e049c99292984cd5b4a40aca453abf2f49a1ac8a99
RUN printf '%s\n' \
    'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20260828T000000Z bookworm main' \
    'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20260828T000000Z bookworm-updates main' \
    'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/20260828T000000Z bookworm-security main' > /etc/apt/sources.list \
    && rm -f /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
       ca-certificates=20230311+deb12u1 curl=7.88.1-10+deb12u15 git=1:2.39.5-0+deb12u3 \
       grep=3.8-5 poppler-utils=22.12.0-2+deb12u3 procps=2:4.0.2-3 \
       tar=1.34+dfsg-1.2+deb12u1 xz-utils=5.4.1-1+deb12u1 \
       iptables=1.8.9-2 util-linux=2.38.1-5+deb12u3 \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL --retry 3 -o /tmp/node.tar.xz https://nodejs.org/dist/v22.20.0/node-v22.20.0-linux-x64.tar.xz \
    && echo '00bbd05e306ea68b6e13e17360d0e2f680b493ef95f2fea1c4296ff7437530bc  /tmp/node.tar.xz' | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
    && curl -fsSL --retry 3 -o /tmp/uv.tar.gz https://github.com/astral-sh/uv/releases/download/0.9.2/uv-x86_64-unknown-linux-gnu.tar.gz \
    && echo 'b775bb84c72210c6c0b9670cfaad0ac2e3953f12a2947d52b57603b4fbae3798  /tmp/uv.tar.gz' | sha256sum -c - \
    && mkdir /tmp/uv && tar -xzf /tmp/uv.tar.gz -C /tmp/uv --strip-components=1 \
    && install -m 0755 /tmp/uv/uv /tmp/uv/uvx /usr/local/bin/ \
    && rm -rf /tmp/node.tar.xz /tmp/uv.tar.gz /tmp/uv
# Standalone digest-pinned Claude Code & Codex CLI binaries for opt-in gVisor CLI harness runs.
RUN curl -fsSL --retry 3 --max-time 180 -o /usr/local/bin/claude \
       https://downloads.claude.ai/claude-code-releases/2.1.332/linux-x64/claude \
    && echo 'a2df1f41bb00250992926420d0063f89b127cb81abdd284dbefb80c50ff1d026  /usr/local/bin/claude' | sha256sum -c - \
    && chmod 0755 /usr/local/bin/claude \
    && curl -fsSL --retry 3 --max-time 180 -o /tmp/codex.tar.gz \
       https://github.com/openai/codex/releases/download/rust-v0.177.4/codex-x86_64-unknown-linux-musl.tar.gz \
    && echo 'ce7f935d57c42f85e579062da33705e99bd1f88dd174d2abd866db077e63d22c  /tmp/codex.tar.gz' | sha256sum -c - \
    && mkdir /tmp/codex && tar -xzf /tmp/codex.tar.gz -C /tmp/codex \
    && install -m 0755 "$(find /tmp/codex -maxdepth 2 -type f -name 'codex*' | head -n 1)" /usr/local/bin/codex \
    && rm -rf /tmp/codex.tar.gz /tmp/codex \
    && claude --version && codex --version
RUN printf '%s\n' 'pillow==12.3.0 --hash=sha256:0847a763afefb695bc912d7c131e7e0632d4edc1d8698f58ddabec8e46b8b6d3' > /tmp/pillow.txt \
    && python3 -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/pillow.txt \
    && rm /tmp/pillow.txt
COPY image_spec.py /tmp/image.py
COPY run-operation /opt/mar/bin/run-operation
COPY managed_agent_cli.py /tmp/managed_agent_cli.py
# The export's exact parse-library pins, installed as its E2B template does (--no-deps, pip check).
RUN python3 -c 'import sys; sys.path.insert(0,"/tmp"); import image; print("\n".join(f"{k}=={v}" for k, v in image.PARSE_LIBRARIES.items()))' > /tmp/parse.txt \
    && python3 -m pip install --no-cache-dir --only-binary=:all: --no-deps -r /tmp/parse.txt \
    && uv pip install --system --no-cache --only-binary=:all: --constraint /tmp/parse.txt \
       pyarrow==26.0.1 scipy==1.18.1 scikit-learn==1.10.0 requests==2.34.2 aiohttp==3.14.5 \
    && python3 -m pip check \
    && rm /tmp/parse.txt
# Standalone digest-pinned Lean 4 toolchain (v4.33.1) for offline proof verification inside gVisor.
RUN curl -fsSL --retry 3 --max-time 300 -o /tmp/lean.zip \
       https://github.com/leanprover/lean4/releases/download/v4.33.1/lean-4.33.1-linux.zip \
    && echo '0376ac87487246b40dd077268c097e701f552e94c6d020d2373b50c7444fa22f  /tmp/lean.zip' | sha256sum -c - \
    && python3 -c 'import os, stat, zipfile; from pathlib import Path; root, skip = Path("/opt/lean"), "src"; root.mkdir(parents=True, exist_ok=True); zf = zipfile.ZipFile("/tmp/lean.zip"); exec("for i in zf.infolist():\n p = Path(i.filename).parts[1:]\n if not p or p[0] == skip: continue\n d = root.joinpath(*p); d.parent.mkdir(parents=True, exist_ok=True); m = i.external_attr >> 16\n if stat.S_ISLNK(m):\n  if os.path.lexists(d): d.unlink()\n  os.symlink(zf.read(i).decode(), d)\n elif i.is_dir(): d.mkdir(exist_ok=True)\n else:\n  d.write_bytes(zf.read(i))\n  if m & 0o777: os.chmod(d, m & 0o777)")' \
    && rm -f /tmp/lean.zip \
    && ln -sf /opt/lean/bin/lean /opt/lean/bin/lake /opt/lean/bin/leanc /usr/local/bin/ \
    && lean --version && lake --version \
    && printf 'theorem souk_lean_ok : 2 + 2 = 4 := rfl\n' > /tmp/check.lean \
    && lean /tmp/check.lean && rm -f /tmp/check.lean
# Isolated google-colab-cli venv so its deps (e.g. cryptography) stay decoupled from PARSE_LIBRARIES.
RUN uv venv /opt/colab-cli --python /usr/local/bin/python3 \
    && uv pip install --python /opt/colab-cli/bin/python --no-cache google-colab-cli==0.8.0 \
    && ln -sf /opt/colab-cli/bin/colab /usr/local/bin/colab \
    && /usr/local/bin/colab --help >/dev/null
# Isolated deepagents venv for out-of-TCB managed-agent harness over host stdio proxy.
RUN uv venv /opt/deepagents --python /usr/local/bin/python3 \
    && uv pip install --python /opt/deepagents/bin/python --no-cache --only-binary=:all: \
       deepagents==0.7.34 langchain-openai==1.7.4 langchain-anthropic==1.7.10 \
    && install -m 0755 /tmp/managed_agent_cli.py /opt/deepagents/bin/managed-agent \
    && rm -f /tmp/managed_agent_cli.py \
    && ln -sf /opt/deepagents/bin/managed-agent /usr/local/bin/managed-agent \
    && /usr/local/bin/managed-agent --version
RUN python3 -c 'import sys; sys.path.insert(0,"/tmp"); import image; from pathlib import Path; Path(image.SELF_CHECK_PATH).write_text("#!/bin/sh\n"+image.SELF_CHECK_COMMAND+"\n"); [Path(p).mkdir(parents=True, exist_ok=True) for p in image.WORKSPACE_DIRECTORIES]' \
    && chmod 0755 /opt/mar/bin/run-operation /usr/local/bin/mar-selfcheck \
    && /usr/local/bin/mar-selfcheck \
    && useradd --create-home --shell /bin/bash user \
    && chown -R root:root /usr/local /opt/mar /opt/colab-cli /opt/deepagents /opt/lean \
    && chmod -R go-w /usr/local /opt/mar /opt/colab-cli /opt/deepagents /opt/lean \
    && chown -R user:user /workspace \
    && rm -f /tmp/image.py && rm -rf /tmp/__pycache__
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
USER user
WORKDIR /workspace
