.PHONY: test list watch install-user clean

test:
	python3 -m unittest discover -s tests -v

list:
	python3 -m sockhound list

watch:
	python3 -m sockhound watch --format text

install-user:
	pip3 install --user .

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf build dist *.egg-info
