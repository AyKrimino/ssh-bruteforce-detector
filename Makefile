run:
	python report.py

test:
	pytest -v

bandit:
	bandit main.py detection.py analysis.py report.py -f txt -o bandit_report.txt

all: run test bandit
