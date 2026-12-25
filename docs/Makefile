.PHONY: all
all: profiling-flow-light.svg profiling-flow-dark.svg

%-light.svg: %.dot Makefile
	dot -Tsvg $< -o $@

%-dark.svg: %.dot dark.sed Makefile
	sed -f dark.sed $< | dot -Gfontcolor='#f0f3f6' -Nfontcolor='#f0f3f6' -Tsvg -o $@
