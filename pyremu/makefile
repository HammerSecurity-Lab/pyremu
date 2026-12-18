CONFIG_GEN = configs_gen.py
ROOT_DIR := $(abspath ..)
repo_abspath = $(if $(filter /%,$(1)),$(1),$(ROOT_DIR)/$(1))

$(CONFIG_GEN): $(wildcard ../mk/*.mk) FORCE
	@rm -f $@.tmp
	@echo '# generated from mk/*.mk by Makefile: do not edit' >> $@.tmp
	@echo '# mem layout' >> $@.tmp
	@echo 'RESERVED_MEM_BASE = $(RESERVED_MEM_BASE)' >> $@.tmp
	@echo 'RESERVED_MEM_SIZE = $(RESERVED_MEM_SIZE)' >> $@.tmp
	@echo 'FW_RESERVED_MEM_BASE = $(FW_RESERVED_MEM_BASE)' >> $@.tmp
	@echo 'FW_RESERVED_MEM_SIZE = $(FW_RESERVED_MEM_SIZE)' >> $@.tmp
	@echo '' >> $@.tmp
	@echo '# platform layout' >> $@.tmp
	@echo 'NUM_HARTS = $(NUM_HARTS)' >> $@.tmp
	@echo 'RAM_BASE = $(RAM_BASE)' >> $@.tmp
	@echo 'RAM_SIZE = $(RAM_SIZE)' >> $@.tmp
	@echo 'ROM_BASE = $(ROM_BASE)' >> $@.tmp
	@echo 'ROM_SIZE = $(ROM_SIZE)' >> $@.tmp
	@echo 'ROM_DTB_OFFSET = $(ROM_DTB_OFFSET)' >> $@.tmp
	@echo 'RAM_DTB_OFFSET = $(RAM_DTB_OFFSET)' >> $@.tmp
	@echo 'RAM_INITRD_TOP_OFFSET = $(RAM_INITRD_TOP_OFFSET)' >> $@.tmp
	@echo 'BOOT_REGS_ADDR = $(BOOT_REGS_ADDR)' >> $@.tmp
	@echo 'BOOT_REGS_SIZE = $(BOOT_REGS_SIZE)' >> $@.tmp
	@echo 'PROG_CNT = $(PROG_CNT)' >> $@.tmp
	@echo 'L2_SIZE = $(L2_SIZE)' >> $@.tmp
	@echo 'ISA = "$(ISA)"' >> $@.tmp
	@echo 'UART_BASE = $(UART_BASE)' >> $@.tmp
	@echo 'SERIAL_BASE = $(SERIAL_BASE)' >> $@.tmp
	@echo 'SPI_BASE = $(SPI_BASE)' >> $@.tmp
	@echo 'I2C_BASE = $(I2C_BASE)' >> $@.tmp
	@echo 'GPIO_BASE = $(GPIO_BASE)' >> $@.tmp
	@echo 'CLINT_BASE = $(CLINT_BASE)' >> $@.tmp
	@echo 'PLIC_BASE = $(PLIC_BASE)' >> $@.tmp
	@echo 'WATCHDOG_BASE = $(WATCHDOG_BASE)' >> $@.tmp
	@echo 'CRNG_BASE = $(CRNG_BASE)' >> $@.tmp
	@echo 'POWER_BASE = $(POWER_BASE)' >> $@.tmp
	@echo 'VIRTIO_BLK_BASE = $(VIRTIO_BLK_BASE)' >> $@.tmp
	@echo 'VIRTIO_NET0_BASE = $(VIRTIO_NET0_BASE)' >> $@.tmp
	@echo 'VIRTIO_NET0_IRQ = $(VIRTIO_NET0_IRQ)' >> $@.tmp
	@echo 'VIRTIO_NET1_BASE = $(VIRTIO_NET1_BASE)' >> $@.tmp
	@echo 'VIRTIO_NET1_IRQ = $(VIRTIO_NET1_IRQ)' >> $@.tmp
	@echo 'VIRTIO_NET1_EIID = $(VIRTIO_NET1_EIID)' >> $@.tmp
	@echo '' >> $@.tmp
	@echo '# arguments for emulator' >> $@.tmp
	@echo 'TLB_ENTRIES = $(TLB_ENTRIES)' >> $@.tmp
	@echo 'PMP_ENTRIES = $(PMP_ENTRIES)' >> $@.tmp
	@echo 'CPU_FREQ_HZ = $(CPU_FREQ_HZ)' >> $@.tmp
	@echo 'TIMER_FREQ = $(TIMER_FREQ)' >> $@.tmp
	@echo 'DEFAULT_TIMEOUT = $(DEFAULT_TIMEOUT)' >> $@.tmp
	@echo 'VIRTIO_PROCESS_BATCH = $(VIRTIO_PROCESS_BATCH)' >> $@.tmp
	@echo 'FAST_LOAD_THRESHOLD = $(FAST_LOAD_THRESHOLD)' >> $@.tmp
	@echo 'NS_PER_INSTR = $(NS_PER_INSTR)' >> $@.tmp
	@echo '' >> $@.tmp
	@echo '' >> $@.tmp
	@echo 'PYREMU_AIA = $(PYREMU_AIA)' >> $@.tmp
	@echo 'IMSIC_M_BASE = $(IMSIC_M_BASE)' >> $@.tmp
	@echo 'IMSIC_S_BASE = $(IMSIC_S_BASE)' >> $@.tmp
	@echo 'APLIC_S_BASE = $(APLIC_S_BASE)' >> $@.tmp
	@echo 'APLIC_M_BASE = $(APLIC_M_BASE)' >> $@.tmp
	@echo 'PYREMU_H_EXT = $(PYREMU_H_EXT)' >> $@.tmp
	@echo 'PYREMU_NO_L2 = $(PYREMU_NO_L2)' >> $@.tmp
	@echo 'PYREMU_NO_TLB = $(PYREMU_NO_TLB)' >> $@.tmp
	@echo 'PYREMU_HAS_SEMIHOSTING = $(PYREMU_HAS_SEMIHOSTING)' >> $@.tmp
	@echo 'PYREMU_EXEC_TRACE = $(PYREMU_EXEC_TRACE)' >> $@.tmp
	@echo '' >> $@.tmp
	@echo 'BINS_DIR = "$(bins_dir)"' >> $@.tmp
	@echo 'ELF_DIR = "$(elf_dir)"' >> $@.tmp
	@echo 'FIRM_DIR = "$(firm_dir)"' >> $@.tmp
	@echo '' >> $@.tmp
	@echo 'PYREMU_HISTORY_FILE = "$(PYREMU_HISTORY_FILE)"' >> $@.tmp
	@echo '' >> $@.tmp
	@echo '# protocol test paths' >> $@.tmp
	@echo 'PROTO_PAYLOAD_DIR = "$(call repo_abspath,$(PROTO_PAYLOAD_DIR))"' >> $@.tmp
	@echo 'PROTO_OUTPUT_DIR = "$(call repo_abspath,$(PROTO_OUTPUT))"' >> $@.tmp
	@echo 'PROTO_SNAPSHOT_DIR = "$(call repo_abspath,$(PROTO_SNAPSHOT_DIR))"' >> $@.tmp
	@echo 'PROTO_CORPUS_DIR = "$(call repo_abspath,$(PROTO_CORPUS_DIR))"' >> $@.tmp
	@echo 'PROTO_SEED_DIR = "$(call repo_abspath,$(PROTO_SEED_DIR))"' >> $@.tmp
	@echo 'PROTO_LOADER_INITRD = "$(call repo_abspath,$(PROTO_LOADER_INITRD))"' >> $@.tmp
	@echo 'PROTO_FIRMWARE = "$(call repo_abspath,$(fw_jump))"' >> $@.tmp
	@echo 'PROTO_KERNEL = "$(call repo_abspath,$(LINUX_IMG))"' >> $@.tmp
	@cmp -s $@.tmp $@ 2>/dev/null && rm -f $@.tmp || mv -f $@.tmp $@
	@echo 'refresh configs_gen.py'

FORCE:
.PHONY: FORCE
