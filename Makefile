.PHONY: test dist clean

PYTHON ?= python3

test:
	$(PYTHON) -m unittest discover -s tests -v

dist:
	mkdir -p dist
	tar -czf dist/leakwright-1.1.0.tar.gz \
		--exclude-vcs \
		--exclude dist \
		--exclude __pycache__ \
		--exclude '*.pyc' \
		--exclude .venv \
		--exclude venv \
		--exclude build \
		--exclude '*.egg-info' \
		.

clean:
	rm -rf dist build *.egg-info leakwright.egg-info
