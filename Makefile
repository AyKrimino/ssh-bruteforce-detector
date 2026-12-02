# Run the main program
run:
	python main.py

# Run unit tests
test:
	pytest -v

# Run the main program and tests
all: run test
