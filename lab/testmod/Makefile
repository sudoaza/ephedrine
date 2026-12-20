KDIR ?= /usr/lib/modules/6.18.68-1-MANJARO/build

obj-m += eph_testhide.o

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
