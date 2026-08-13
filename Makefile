.PHONY: install dev test demo attack novelty experiment clean

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

test:
	pytest -q

demo:
	python -m blindaudit

attack:
	python examples/baseline_attack.py

novelty:
	python examples/novelty_demo.py

experiment:
	pip install -e ".[experiments]" >/dev/null
	python experiments/extraction_curve.py
	python experiments/dp_defense.py

clean:
	rm -rf experiments/out examples/out **/__pycache__ .pytest_cache *.egg-info src/*.egg-info
