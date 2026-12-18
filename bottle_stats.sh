#!/bin/bash


function top_formula() {
	brew info --analytics | cut -c 9-60 | grep -v '[(\/\-]'
}

function bottled_or_unneeded() {
	pushd /usr/local/Homebrew/Library/Taps/homebrew/homebrew-core/Formula
	egrep -l '(sha256.* => :big_sur|bottle :unneeded)' *.rb | sed 's/\.rb$//' | xargs | sort
	popd
}

echo "Formula: $(top_formula | wc -w)"
echo "Bottled: $(bottled_or_unneeded | wc -w)"
