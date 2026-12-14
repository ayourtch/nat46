#!/bin/bash
# upstream-status.sh — quanto siamo indietro rispetto ad ayourtch/nat46 master.
#
# Automazione giornaliera: nel fork tosomax/nat46 il workflow
# .github/workflows/upstream-sync.yml (sul branch master, dove girano gli
# schedule) apre/aggiorna una issue con commit nuovi, overlap e prova di
# merge; questo script fa lo stesso controllo in locale.
#
# Uso:  scripts/upstream-status.sh            (fa fetch upstream, poi confronta)
#       SKIP_FETCH=1 scripts/upstream-status.sh
#
# Mostra: commit nuovi, file toccati upstream, overlap con i nostri file,
# e se il merge sarebbe pulito o in conflitto (dry-run in un worktree temporaneo).
set -u
root=$(git rev-parse --show-toplevel 2>/dev/null) || root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 1

BRANCH=${BRANCH:-openwrt-25.12.6-filogic-perf}
UPSTREAM=${UPSTREAM:-upstream/master}

if [ "${SKIP_FETCH:-0}" != 1 ]; then
  if git remote get-url upstream >/dev/null 2>&1; then
    git fetch -q upstream master || { echo "fetch upstream fallito"; exit 1; }
  else
    git fetch -q https://github.com/ayourtch/nat46.git master:refs/remotes/upstream/master || exit 1
  fi
fi

if ! git rev-parse --verify -q "$UPSTREAM" >/dev/null; then
  echo "ref $UPSTREAM assente: fai prima 'git fetch upstream'"; exit 1
fi

behind=$(git rev-list --count "HEAD..$UPSTREAM")
ahead=$(git rev-list --count "$UPSTREAM..HEAD")
echo "branch:   $BRANCH ($(git rev-parse --short HEAD))"
echo "upstream: $UPSTREAM ($(git rev-parse --short "$UPSTREAM"))"
echo "dietro:   $behind commit   |   avanti: $ahead commit"

if [ "$behind" = 0 ]; then
  echo "=> aggiornati"
  exit 0
fi

base=$(git merge-base HEAD "$UPSTREAM")
echo
echo "== nuovi commit upstream =="
git log --oneline --no-decorate "HEAD..$UPSTREAM"

echo
echo "== diffstat upstream =="
git diff --stat "$base..$UPSTREAM"

echo
echo "== file toccati da entrambi (possibili conflitti) =="
git diff --name-only "$base..$UPSTREAM" | sort > /tmp/upstream-files.txt
git diff --name-only "$base..HEAD"      | sort > /tmp/our-files.txt
overlap=$(comm -12 /tmp/upstream-files.txt /tmp/our-files.txt)
if [ -n "$overlap" ]; then echo "$overlap"; else echo "(nessuno)"; fi

echo
echo "== prova di merge (dry-run) =="
tmpwt=$(mktemp -d /tmp/nat46-sync-XXXXXX)
git worktree add -q --detach "$tmpwt" HEAD || exit 1
if git -C "$tmpwt" merge --no-commit --no-ff "$UPSTREAM" >/tmp/nat46-merge-dry.log 2>&1; then
  echo "merge PULITO: si può sincronizzare in automatico"
  rc=0
else
  echo "merge IN CONFLITTO nei file:"
  git -C "$tmpwt" diff --name-only --diff-filter=U | sed 's/^/  /'
  rc=1
fi
git -C "$tmpwt" merge --abort >/dev/null 2>&1 || true
git worktree remove --force "$tmpwt" >/dev/null 2>&1 || true

echo
echo "== prossimo passo =="
cat <<EOF
  git worktree add -b sync/upstream-$(date +%Y%m%d) /tmp/nat46-sync $BRANCH
  cd /tmp/nat46-sync && git merge upstream/master
  # risolvere i conflitti, build SDK, aggiornare docs/UPSTREAM-SYNC.md + patches/upstream-master/
  # poi fast-forward del branch e push (con review)
EOF
exit $rc
