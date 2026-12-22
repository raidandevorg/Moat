#!/bin/sh
# Category: build script (Keep, the VM's system disc).
# Purpose: builds boot.iso, the read-only disc every Keep VM starts from, and image.json, the record `moat run` checks
#   it against. The disc holds a Linux kernel, Python, llama-server and llmguard/guest, and no shell, package manager,
#   login or network driver.
# Where it fits: run once per Moat version, on a disposable Alpine Linux machine or container (README.md here). Copy
#   the two files to ~/.llmguard/keep/image on the Windows PC.
# Main entry points: sh deploy/hyperv/build-image.sh REPO_FOLDER OUTPUT_FOLDER   (as root)
# Reads/writes: installs Alpine packages on the machine it runs on, downloads the llama.cpp source, writes
#   OUTPUT_FOLDER/boot.iso and OUTPUT_FOLDER/image.json, works in a temporary folder.
# Rules: Alpine packages are checked by apk's signatures. llama.cpp is fetched by tag and the exact commit is written
#   to image.json; set LLAMA_COMMIT to insist on one. The build stops if a shell, a setuid file or an unknown
#   llama-server option is found.
# Tests: `sh -n` and a check of the module list in tests/test_keeprun.py. NOT RUN YET: no Linux machine was available.
# Gotchas: LLAMA_TAG must not be older than the floor in config_audit.MIN_SAFE. The processor needs AVX2. The kernel
#   is not signed by Microsoft, so the VM starts with Secure Boot off and the disc's hash is checked instead.
set -eu

[ $# -eq 2 ] || { echo "usage: build-image.sh REPO_FOLDER OUTPUT_FOLDER" >&2; exit 2; }
repo=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
LLAMA_TAG=${LLAMA_TAG:-b11865}
LLAMA_COMMIT=${LLAMA_COMMIT:-}
# In this order; modprobe adds what each one depends on. No network driver (hv_netvsc) and no IPv6 on purpose.
MODULES="hv_vmbus hv_storvsc sr_mod isofs loop squashfs vsock hv_sock hyperv_keyboard"

[ -f /etc/alpine-release ] && [ "$(id -u)" = 0 ] || { echo "run this as root on Alpine Linux" >&2; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo "x86-64 only" >&2; exit 1; }
apk add --no-cache build-base cmake git linux-headers python3 squashfs-tools xorriso mtools grub grub-efi cpio kmod \
    busybox-static
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
boot=$work/boot
tree=$work/initramfs
disc=$work/disc
mkdir -p "$root" "$boot" "$tree/bin" "$tree/modules" "$disc/boot/grub"

new_root() {    # new_root FOLDER PACKAGE...
    target=$1
    shift
    apk --root "$target" --initdb --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
        --no-cache --no-scripts add "$@"
}

echo "== llama-server $LLAMA_TAG"
git clone --quiet --depth 1 --branch "$LLAMA_TAG" https://github.com/ggml-org/llama.cpp "$work/llama"
commit=$(git -C "$work/llama" rev-parse HEAD)
[ -z "$LLAMA_COMMIT" ] || [ "$LLAMA_COMMIT" = "$commit" ] || { echo "commit is $commit, not $LLAMA_COMMIT" >&2; exit 1; }
cmake -S "$work/llama" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF \
    -DGGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON -DGGML_OPENMP=OFF -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=OFF \
    -DLLAMA_BUILD_TESTS=OFF -DCMAKE_EXE_LINKER_FLAGS=-static
cmake --build "$work/build" --target llama-server -j "$(nproc)"

echo "== system"
new_root "$root" python3
site=$(ls -d "$root"/usr/lib/python3.*/site-packages)
mkdir -p "$root/proc" "$root/sys" "$root/dev" "$root/scratch" "$root/model" "$root/etc" "$root/usr/lib/moat" \
    "$site/moatguest"
cp "$work/build/bin/llama-server" "$root/usr/bin/llama-server"
for f in __init__ agent bpf probes sandbox; do
    tr -d '\r' < "$repo/llmguard/guest/$f.py" > "$site/moatguest/$f.py"
done
export PYTHONPATH="$site"
python3 -B -m moatguest.bpf "$repo/deploy/seccomp-ollama.json" "$root/usr/lib/moat/runner.bpf"
"$root/usr/bin/llama-server" --help > "$work/help.txt" 2>&1 || true
for flag in $(python3 -B -c 'from moatguest.agent import RUNNER_FLAGS as f; print(*f)'); do
    grep -q -e "$flag" "$work/help.txt" || { echo "this llama-server has no option $flag" >&2; exit 1; }
done
source_hash=$(python3 -B -c 'import moatguest; print(moatguest.source_hash())')
unset PYTHONPATH
printf 'root:x:0:0:root:/:/none\nmoat:x:10001:10001:moat:/scratch:/none\n' > "$root/etc/passwd"
printf 'root:x:0:\nmoat:x:10001:\n' > "$root/etc/group"
printf 'nameserver 127.0.0.1\n' > "$root/etc/resolv.conf"
printf '127.0.0.1 localhost\n' > "$root/etc/hosts"
rm -rf "$root/tmp" "$root/var" "$root/lib/apk" "$root/usr/lib/apk" "$root/etc/apk" "$root/root" "$root/home"
ln -s /scratch "$root/tmp"
find "$root" \( -name sh -o -name ash -o -name bash -o -name busybox -o -name apk \) ! -type d -exec rm -f {} +
bad=$(find "$root" -type f \( -perm -4000 -o -perm -2000 \))
[ -z "$bad" ] || { echo "setuid files in the image: $bad" >&2; exit 1; }
chown -R 0:0 "$root"
chmod -R go-w "$root"
mksquashfs "$root" "$disc/root.sqf" -noappend -all-root -quiet

echo "== kernel"
new_root "$boot" linux-virt
version=$(ls "$boot/lib/modules")
depmod -b "$boot" "$version"
: > "$tree/modules.list"
for m in $MODULES; do
    modprobe -d "$boot" -S "$version" --show-depends "$m" > "$work/deps.txt"
    while read -r kind file _; do
        [ "$kind" = insmod ] || continue        # the rest is built into the kernel
        name=$(basename "$file" .gz)
        [ -f "$tree/modules/$name" ] && continue
        case $file in *.gz) gunzip -c "$file" ;; *) cat "$file" ;; esac > "$tree/modules/$name"
        echo "$name" >> "$tree/modules.list"
    done < "$work/deps.txt"
done
cp /bin/busybox.static "$tree/bin/busybox"
tr -d '\r' < "$repo/deploy/hyperv/init" > "$tree/init"
chmod 755 "$tree/init" "$tree/bin/busybox"
(cd "$tree" && find . | cpio -o -H newc --quiet | gzip -9) > "$disc/boot/initramfs"
cp "$boot/boot/vmlinuz-virt" "$disc/boot/vmlinuz"
cat > "$disc/boot/grub/grub.cfg" <<'END'
set timeout=0
menuentry "Moat Keep" {
    linux /boot/vmlinuz console=tty0 quiet ipv6.disable=1 lockdown=integrity init_on_free=1
    initrd /boot/initramfs
}
END

echo "== disc"
grub-mkrescue -o "$out/boot.iso" "$disc" -- -volid MOATKEEP
python3 - "$out" "$source_hash" "$LLAMA_TAG" "$commit" "$version" <<'END'
import hashlib, json, sys, time
out, source, tag, commit, kernel = sys.argv[1:]
digest = hashlib.sha256()
with open(out + "/boot.iso", "rb") as fh:
    while chunk := fh.read(1 << 22):
        digest.update(chunk)
with open(out + "/image.json", "w") as fh:
    json.dump({"sha256": digest.hexdigest(), "guest_source": source, "llama_cpp": tag, "llama_commit": commit,
               "kernel": kernel, "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, fh, indent=2)
print("boot.iso", digest.hexdigest())
END
