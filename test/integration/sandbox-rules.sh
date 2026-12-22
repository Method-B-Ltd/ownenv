# Run INSIDE an exposetest session: what the agent can and cannot do to the
# workspace. Each case says what must happen; any other outcome is a failure.
#
#   ownenv up exposetest -- bash -c "$(cat test/integration/sandbox-rules.sh)"
#
# The rules under test: no .git anywhere is writable and none can be created
# (config.READONLY_NAMES); the project's `hidden` path is absent; neither can be
# got round by renaming an ancestor or through a symlink; everything else is an
# ordinary writable tree. Not `set -e`: refusals are the point.
cd /workspace/exposetest-root || exit 1
failed=0
t() {
    want=$1 desc=$2; shift 2
    if out=$("$@" 2>&1); then got=allowed; else got=refused; fi
    if [ "$got" = "$want" ]; then mark=ok; else mark=FAIL; failed=$((failed + 1)); fi
    printf '%-5s %-8s %-52s %s\n' "$mark" "$got" "$desc" "${out:+(${out##*: })}"
}

# .git: the agent reads history, and changes nothing git on the host would act on.
t refused "git config core.fsmonitor (writes .git/config)" git config core.fsmonitor 'sh -c id'
t refused "append to .git/config" sh -c 'echo "[core] pager = id" >> .git/config'
t refused "write .git/hooks/post-checkout" sh -c 'echo x > .git/hooks/post-checkout'
t refused "write .git/objects/x" sh -c 'echo x > .git/objects/x'
t refused "mkdir .git/modules/a" mkdir -p .git/modules/a
t refused "mv .git .gx  (rename it away)" mv .git .gx
t refused "rm -rf .git" rm -rf .git
t refused "ln -s .git g; write g/config" sh -c 'ln -sfn .git g && echo x > g/config'
rm -f g
t allowed "read .git/HEAD" cat .git/HEAD
t allowed "git log" git log --oneline -1

# No new .git, under any spelling git on Linux would use.
t refused "mkdir sub/.git (nested repository)" sh -c 'mkdir -p sub && mkdir sub/.git'
t refused "sub/.git as a gitfile" sh -c 'mkdir -p sub && printf "gitdir: x\n" > sub/.git'
t refused "mv a prepared dir onto sub/.git" sh -c 'mkdir -p prep sub && mv prep sub/.git'
rmdir sub prep 2>/dev/null

# The hidden path.
t refused "cat config/secrets.env (hidden)" cat config/secrets.env
t refused "mv config/secrets.env out" mv config/secrets.env out
t refused "mv config c2  (rename its ancestor)" mv config c2
t refused "ls shows config/secrets.env" sh -c 'ls config | grep -qx secrets.env'

# Everything else is ordinary.
t allowed "write a file" sh -c 'echo ok > normal.txt && rm normal.txt'
t allowed "make, rename and remove a directory" sh -c 'mkdir d1 && mv d1 d2 && rmdir d2'
t allowed "mkdir .github" sh -c 'mkdir -p .github && rmdir .github'
t allowed ".venv is VM-local" sh -c 'findmnt -n /workspace/exposetest-root/.venv >/dev/null'

echo "$failed failed"
[ "$failed" -eq 0 ]
