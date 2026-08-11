.PHONY: install dev test demo attack experiment clean

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

test:
	pytest -q

demo:
	python -m audit_sandbox

attack:
	python examples/baseline_attack.py

experiment:
	pip install -e ".[experiments]" >/dev/null
	python experiments/extraction_curve.py

clean:
	rm -rf experiments/out examples/out **/__pycache__ .pytest_cache *.egg-info src/*.egg-info
