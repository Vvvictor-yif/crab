all: kernel user

user: cfg_lbbps cfg_lbbps_quic

obj-m += lbbps_main.o lbbps_quic_main.o
kernel:
	 make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
	 make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
	 rm -f *.o cfg_lbbps cfg_lbbps_quic
