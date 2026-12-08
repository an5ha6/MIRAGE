# Demo: audit a Cowrie decoy with `mirage probe`

Everything here runs on your own machine against services you start yourself.

## 1. Start a stock Cowrie and a real OpenSSH

**With Docker:**

```bash
docker run -d --name cowrie -p 2222:2222 cowrie/cowrie:latest
```

**Without Docker (Linux or WSL):**

```bash
git clone --depth 1 https://github.com/cowrie/cowrie.git && cd cowrie
python3 -m venv cowrie-env && . cowrie-env/bin/activate
pip install -e .
cowrie start            # SSH honeypot on port 2222
```

**Real OpenSSH as a control** (no root needed; any port above 1024):

```bash
mkdir -p ~/sshd-lab && cd ~/sshd-lab
ssh-keygen -q -t ed25519 -N "" -f hostkey
cat > sshd_config <<EOF
Port 2200
HostKey $PWD/hostkey
PidFile $PWD/sshd.pid
UsePAM no
AuthorizedKeysFile $PWD/authorized_keys
EOF
cp ~/.ssh/id_ed25519.pub authorized_keys     # key used for the --session shell checks
/usr/sbin/sshd -f $PWD/sshd_config -E $PWD/sshd.log
```

## 2. Score both

```bash
pip install -e ".[session]"

mirage probe 127.0.0.1 --authorized --session                 # port profile finds 2222, scores Cowrie: 100
mirage probe 127.0.0.1:2200 --authorized --ports none --session \
    --ssh-user "$USER" --ssh-key ~/.ssh/id_ed25519             # real OpenSSH: 0
```

## 3. Harden the decoy and score it again

```bash
cp demo/cowrie-hardened.cfg <cowrie>/etc/cowrie.cfg
cp demo/userdb.txt          <cowrie>/etc/userdb.txt
cowrie restart              # Docker: mount both files into the container's Cowrie etc/ directory

mirage probe 127.0.0.1:2222 --authorized --ports none --session
# 59 / SUSPICIOUS: banner, hostname, kernel and random-password tells are gone.
# Still visible from outside: no @openssh.com ciphers or MACs, and SHA-1 ssh-rsa.

mirage probe 127.0.0.1:2222 --authorized --ports none --session \
    --ssh-user root --ssh-password decoy-lab-password
# 99 / LIKELY HONEYPOT: once logged in, the shell emulation gaps give it away
# (dummy coreutils, `echo ~`, awk, getconf, /proc, exec channel handling).
```

The remaining findings are the realism to-do list for this decoy.
