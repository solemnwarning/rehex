#!/usr/bin/env bash

set -euo pipefail

if [ "$#" -ne "1" ]
then
	echo "Usage: $0 <version number>" 1>&2
	exit 64 # EX_USAGE
fi

version="$1"
timestamp="$(date '+%s')"

# Version numbers for releases are constrained to x.x.x format because macOS
# requires that format for its application bundles, and we add an extra .0 to
# the end when generating the Windows version resource.

if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
then
	echo "Version number must be of the format x.x.x" 1>&2
	exit 64 # EX_USAGE
fi

if [ -n "$(git tag -l "$version")" ]
then
	echo "Tag $version already exists, aborting" 1>&2
	exit 73 # EX_CANTCREAT
fi

current_branch="$(git branch --show-current)"

if [ -z "$current_branch" ]
then
	echo "We do not appear to be on a Git branch currently, aborting" 1>&2
	exit 73 # EX_CANTCREAT
fi

if [ -n "$(git status --porcelain --untracked-files=no)" ]
then
	echo "There are uncommitted changes, aborting" 1>&2
	exit 73 # EX_CANTCREAT
fi

if [ -e "VERSION.mk" ]
then
	echo "VERSION.mk file already exists, aborting" 1>&2
	exit 73 # EX_CANTCREAT
fi

if [ -e "VERSION.bat" ]
then
	echo "VERSION.bat file already exists, aborting" 1>&2
	exit 73 # EX_CANTCREAT
fi

if [ -e "MANIFEST" ]
then
	echo "MANIFEST file already exists, aborting" 1>&2
	exit 73 # EX_CANTCREAT
fi

cat > "VERSION.mk" <<EOF
VERSION := $version
DIST_TIMESTAMP := $timestamp
EOF

printf '@ECHO OFF\r\nSET VERSION=%s\r\n' "$version" > "VERSION.bat"

(git ls-files && echo MANIFEST && echo VERSION.mk && echo VERSION.bat) | LC_ALL=C sort > "MANIFEST"

# Detach from branch before comitting tag commit.

git checkout --detach

git add \
	MANIFEST \
	VERSION.bat \
	VERSION.mk

git commit -m "Release $version"
git tag "$version"

# Return to the previous working branch.

git checkout "$current_branch"

echo "Tag $version created - manually check it and then push to the server"
