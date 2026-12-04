.PHONY: init demo quickstart doctor serve test redteam lint typecheck

init:
	shield init
	shield validate-config
	shield db introspect

demo:
	shield quickstart --demo

quickstart:
	shield quickstart

doctor:
	shield doctor

serve:
	shield serve --port 8000

test:
	pytest -v

redteam:
	shield redteam

lint:
	ruff check src tests plugins

typecheck:
	mypy src/localshield
