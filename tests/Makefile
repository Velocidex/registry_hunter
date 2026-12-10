alll: test

test:
	go test -v . -test.count 1

test_update:
	go test -v . -update

clean:
	rm -rf ./archives/*.7z ./test_files/APTSimulatorVM_RegistryHives_Server2022

golden:
	./velociraptor golden -v --definitions ../output/ --config ./test_cases/test.config.yaml ./test_cases/
