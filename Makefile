run: 
	python report.py

test:
	pytest -v

bandit:
	bandit main.py detection.py analysis.py report.py -f txt -o bandit_report.txt
	cat bandit_report.txt

strict:
	python report.py --threshold 3 --window 5 --users 2 --output output_strict

full:
	python report.py --file OpenSSH_2k.log --output output_full

clean:
	rm -rf output output_strict output_full bandit_report.txt

all: 
	run test bandit
