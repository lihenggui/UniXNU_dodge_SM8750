// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <pexpert/pexpert.h>
#include <sys/fcntl.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>

static const char path[] = "/private/var/db/unixnu-qemu-persistence";
static const char marker[] = "UniXNU iPadOS 27 guest APFS persistence\n";
volatile unsigned dodge_qemu_data_probe_phase;
volatile int dodge_qemu_data_probe_error;

__attribute__((noinline)) void
dodge_qemu_data_probe_checkpoint(void)
{
	__asm__ volatile("" ::: "memory");
}

int
dodge_qemu_data_probe(vnode_t root)
{
	unsigned enabled = 0, reset = 0;
	if (!PE_parse_boot_argn("dodge-qemu-data-probe", &enabled, sizeof(enabled)) || enabled != 1)
		return 0;
	PE_parse_boot_argn("data-reset", &reset, sizeof(reset));
	const bool fresh = reset == 1;
	const int mode = fresh ? FWRITE | O_CREAT | O_EXCL | O_NOFOLLOW : FREAD | O_NOFOLLOW;
	vfs_context_t context = vfs_context_current();
	vnode_t directory = NULL, file = NULL;
	int error = vnode_lookup("/private/var/db", 0, &directory, context);
	if (!error && vnode_mount(directory) != vnode_mount(root))
		error = EXDEV;
	if (!error)
		error = vnode_open(path, mode, 0600, 0, &file, context);
	if (!error && (vnode_vtype(file) != VREG || vnode_mount(file) != vnode_mount(root)))
		error = EXDEV;
	if (!error) {
		int residual = 0;
		char readback[sizeof(marker)] = {0};
		error = vn_rdwr(fresh ? UIO_WRITE : UIO_READ, file, fresh ? (char *)marker : readback,
		    sizeof(marker) - 1, 0, UIO_SYSSPACE, IO_SYNC, vfs_context_ucred(context), &residual, current_proc());
		if (!error && (residual || (!fresh && memcmp(readback, marker, sizeof(marker) - 1))))
			error = EIO;
	}
	if (!error && fresh)
		error = VNOP_FSYNC(file, MNT_WAIT, context);
	if (!error && fresh)
		error = VNOP_FSYNC(directory, MNT_WAIT, context);
	if (!error && fresh)
		error = VNOP_IOCTL(file, F_FULLFSYNC, NULL, 0, context);
	if (file) {
		int close_error = vnode_close(file, fresh ? FWRITE | FWASWRITTEN : FREAD, context);
		if (!error)
			error = close_error;
	}
	if (directory)
		vnode_put(directory);
	dodge_qemu_data_probe_error = error;
	dodge_qemu_data_probe_phase = error ? 3 : fresh ? 1 : 2;
	dodge_qemu_data_probe_checkpoint();
	return error;
}
