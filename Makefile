# A plain assignment: only a command-line NAME=... overrides it, never the environment.
NAME = lab
PY := /usr/bin/python3 -I
LAB := $(PY) bin/lab

.PHONY: create start stop status shell verify reset destroy clean test test-e2e lock-packages

create start stop status shell verify reset destroy:
	@$(LAB) $@ '$(NAME)'

clean:
	@$(LAB) clean

# Maintainer step: re-resolve the pinned .deb closure (boots a network-less VM).
lock-packages:
	@$(LAB) lock-packages

test:
	$(PY) -m unittest discover -s tests -t . -p 'test_unit*.py'

test-e2e:
	$(PY) -m unittest discover -v -s tests -t . -p 'test_e2e*.py'
