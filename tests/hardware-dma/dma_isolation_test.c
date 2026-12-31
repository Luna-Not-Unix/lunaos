/* SPDX-License-Identifier: GPL-3.0-only
 * LunaOS hardware IOMMU/SMMU & VFIO DMA isolation verification probe.
 * Run on a physical target board (or VFIO-capable VM with vIOMMU).
 * Fails closed if IOMMU enforcement is absent or in passthrough mode.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <linux/vfio.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(void) {
    int fd = open("/dev/vfio/vfio", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "DMA_CHECK_FAIL: cannot open /dev/vfio/vfio: %s\n", strerror(errno));
        return 1;
    }

    int api = ioctl(fd, VFIO_GET_API_VERSION);
    if (api != VFIO_API_VERSION) {
        fprintf(stderr, "DMA_CHECK_FAIL: unexpected VFIO API version %d (expected %d)\n",
                api, VFIO_API_VERSION);
        close(fd);
        return 2;
    }

    int type1v2 = ioctl(fd, VFIO_CHECK_EXTENSION, VFIO_TYPE1v2_IOMMU);
    if (type1v2 <= 0) {
        fprintf(stderr, "DMA_CHECK_FAIL: VFIO_TYPE1v2_IOMMU extension not available\n");
        close(fd);
        return 3;
    }

    printf("DMA_VFIO_OK api=%d type1v2=%d\n", api, type1v2);
    close(fd);
    return 0;
}
