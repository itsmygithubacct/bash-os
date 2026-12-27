/* SPDX-License-Identifier: MIT */
/* USB enumeration from Linux sysfs and usbfs. */
#include <config.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <linux/usbdevice_fs.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "finish-output.h"

static WORD_LIST *words;
static const char *prog;

char *lsusb_doc[] = {
    "Show devices attached to USB buses.",
    "  -v, --verbose          include descriptors or add detail to the tree",
    "  -s [[bus]:][devnum]   match decimal bus and device numbers",
    "  -d [vendor]:[product]  match hexadecimal vendor and product IDs",
    "  -D device             inspect a USB device node",
    "  -t, --tree            show ports, interfaces and drivers",
    "  -V, --version         print the usbutils version",
    "  -h, --help            display this option summary",
    NULL
};

static void
usage (FILE *out)
{
    fprintf (out, "Usage: lsusb [options]...\n");
    for (int i = 0; lsusb_doc[i]; i++)
        fprintf (out, "%s\n", lsusb_doc[i]);
}

#define USB_SYS "/sys/bus/usb/devices"
#define USB_DEV "/dev/bus/usb"

typedef struct {
    char key[64], node[64], vendor[256], product[256];
    char manufacturer[256], model[256], serial[256], speed[32];
    int bus, num, vid, pid, ports;
} Device;

static Device *devices;
static size_t count;
static int verbose;

static void
attribute (const char *key, const char *name, char *buf, size_t size)
{
    char path[256];
    snprintf (path, sizeof path, USB_SYS "/%s/%s", key, name);
    FILE *f = fopen (path, "r");
    *buf = 0;
    if (f) {
        if (fgets (buf, size, f))
            buf[strcspn (buf, "\r\n")] = 0;
        fclose (f);
    }
}

static int
number (const char *key, const char *name, int base)
{
    char s[32];
    attribute (key, name, s, sizeof s);
    return strtol (s, NULL, base);
}

static int
order (const void *a, const void *b)
{
    const Device *x = a, *y = b;
    return x->bus == y->bus ? x->num - y->num : x->bus - y->bus;
}

static void
enumerate (void)
{
    DIR *dir = opendir (USB_SYS);
    if (!dir)
        return;
    struct dirent *entry;
    while ((entry = readdir (dir))) {
        const char *key = entry->d_name;
        if (*key == '.' || strchr (key, ':') || strlen (key) >= sizeof devices->key)
            continue;
        int bus = number (key, "busnum", 10), num = number (key, "devnum", 10);
        if (bus < 1 || bus > 255 || num < 1 || num > 127)
            continue;
        if (!(count % 16))
            devices = xrealloc (devices, (count + 16) * sizeof *devices);
        Device *d = &devices[count++];
        *d = (Device) { .bus = bus, .num = num };
        strcpy (d->key, key);
        snprintf (d->node, sizeof d->node, USB_DEV "/%03d/%03d", bus, num);
        d->vid = number (key, "idVendor", 16);
        d->pid = number (key, "idProduct", 16);
        d->ports = number (key, "maxchild", 10);
        attribute (key, "manufacturer", d->manufacturer, sizeof d->manufacturer);
        attribute (key, "product", d->model, sizeof d->model);
        attribute (key, "serial", d->serial, sizeof d->serial);
        attribute (key, "speed", d->speed, sizeof d->speed);
    }
    closedir (dir);
    if (count)
        qsort (devices, count, sizeof *devices, order);
}

/* USB class codes form a three-level hierarchy. A missing subclass
   label does not preclude a more specific protocol entry. */
typedef struct {
    int cls, sub, protocol;
    char label[128];
} ClassLabel;

static ClassLabel labels[1024];
static size_t nlabels;

static void
add_label (int cls, int sub, int protocol, const char *name)
{
    if (nlabels < sizeof labels / sizeof *labels) {
        ClassLabel *l = &labels[nlabels++];
        l->cls = cls;
        l->sub = sub;
        l->protocol = protocol;
        snprintf (l->label, sizeof l->label, "%.127s", name);
    }
}

static const char *
label (int cls, int sub, int protocol)
{
    for (size_t i = 0; i < nlabels; i++)
        if (labels[i].cls == cls && labels[i].sub == sub && labels[i].protocol == protocol)
            return labels[i].label;
    return protocol < 0 ? "[unknown]" : "";
}

static void
class_names (void)
{
    FILE *f = fopen ("/usr/lib/udev/hwdb.d/20-usb-classes.hwdb", "r");
    if (!f)
        return;
    char line[512];
    unsigned cls, sub, protocol;
    int fields = 0;
    while (fgets (line, sizeof line, f)) {
        line[strcspn (line, "\r\n")] = 0;
        if (*line != ' ')
            fields = sscanf (line, "usb:v*p*d*dc%2xdsc%2xdp%2x", &cls, &sub, &protocol);
        else if (fields > 0 && !strncmp (line, " ID_USB_", 8)) {
            char *value = strchr (line, '=');
            if (value)
                add_label (cls, fields > 1 ? (int) sub : -1, fields > 2 ? (int) protocol : -1, value + 1);
        }
    }
    fclose (f);
}

static void
ids_classes (FILE *f, char *line)
{
    int cls = -1, sub = -1;
    do {
        line[strcspn (line, "\r\n")] = 0;
        if (!*line || *line == '#')
            continue;
        int depth = strspn (line, "\t");
        if (!depth && strncmp (line, "C ", 2))
            break;
        char *start = line + (depth ? depth : 2), *end;
        long code = strtol (start, &end, 16);
        if (end - start != 2 || *end != ' ' || code < 0 || code > 255)
            continue;
        while (*end == ' ')
            end++;
        if (!depth) {
            cls = code;
            sub = -1;
        } else if (depth == 1)
            sub = code;
        add_label (cls, sub, depth == 2 ? code : -1, end);
    } while (fgets (line, 1024, f));
}

/* Only retain names for attached devices. Each product is nested under
   its vendor in usb.ids. Stop at the class section. */
static int
names (void)
{
    FILE *f = fopen ("/usr/share/hwdata/usb.ids", "r");
    if (!f)
        f = fopen ("/usr/share/misc/usb.ids", "r");
    if (!f)
        f = fopen ("/var/lib/usbutils/usb.ids", "r");
    if (!f)
        return 0;
    char line[1024];
    int vendor = -1;
    while (fgets (line, sizeof line, f)) {
        line[strcspn (line, "\r\n")] = 0;
        if (!strncmp (line, "C ", 2)) {
            ids_classes (f, line);
            break;
        }
        int product = *line == '\t';
        char *start = line + product, *end;
        long id = strtol (start, &end, 16);
        if (end - start != 4 || *end != ' ' || id < 0 || id > 65535)
            continue;
        if (!product)
            vendor = id;
        while (*end == ' ')
            end++;
        for (size_t i = 0; i < count; i++) {
            Device *d = &devices[i];
            if (d->vid == vendor && (!product || d->pid == id))
                snprintf (product ? d->product : d->vendor, sizeof d->vendor, "%.255s", end);
        }
    }
    fclose (f);
    return 1;
}

/* Distribution images often ship udev's text database instead of usb.ids.
   Match the vendor and product records for each USB modalias. */
static void
hwdb_names (void)
{
    FILE *f = fopen ("/usr/lib/udev/hwdb.d/20-usb-vendor-model.hwdb", "r");
    if (!f)
        return;
    char line[1024];
    int vid = -1, pid = -1;
    while (fgets (line, sizeof line, f)) {
        line[strcspn (line, "\r\n")] = 0;
        if (!strncmp (line, "usb:v", 5)) {
            unsigned v, p;
            int fields = sscanf (line, "usb:v%4xp%4x", &v, &p);
            vid = fields >= 1 ? (int) v : -1;
            pid = fields == 2 ? (int) p : -1;
        } else if (*line == ' ' && vid >= 0) {
            const char *prefix = pid < 0 ? " ID_VENDOR_FROM_DATABASE=" : " ID_MODEL_FROM_DATABASE=";
            if (strncmp (line, prefix, strlen (prefix)))
                continue;
            for (size_t i = 0; i < count; i++) {
                Device *d = &devices[i];
                char *dest = pid < 0 ? d->vendor : d->product;
                if (d->vid == vid && (pid < 0 || pid == d->pid) && !*dest)
                    snprintf (dest, sizeof d->vendor, "%.255s", line + strlen (prefix));
            }
        }
    }
    fclose (f);
}

static unsigned
le16 (const unsigned char *p)
{
    return p[0] | (p[1] << 8);
}

static void
endpoint (const unsigned char *p)
{
    static const char *const transfer[] = { "Control", "Isochronous", "Bulk", "Interrupt" };
    static const char *const sync[] = { "None", "Asynchronous", "Adaptive", "Synchronous" };
    static const char *const use[] = { "Data", "Feedback", "Implicit feedback Data", "Reserved" };
    unsigned packet = le16 (p + 4);
    printf ("      Endpoint Descriptor:\n"
            "        bLength             %5u\n"
            "        bDescriptorType     %5u\n"
            "        bEndpointAddress     0x%02x  EP %u %s\n"
            "        bmAttributes        %5u\n"
            "          Transfer Type            %s\n"
            "          Synch Type               %s\n"
            "          Usage Type               %s\n"
            "        wMaxPacketSize     0x%04x  %ux %u bytes\n"
            "        bInterval           %5u\n",
            p[0], p[1], p[2], p[2] & 15, p[2] & 128 ? "IN" : "OUT", p[3],
            transfer[p[3] & 3], sync[(p[3] >> 2) & 3], use[(p[3] >> 4) & 3],
            packet, 1 + ((packet >> 11) & 3), packet & 2047, p[6]);
}

static void
configuration (const unsigned char *p, int super, const char *name)
{
    printf ("  Configuration Descriptor:\n"
            "    bLength             %5u\n"
            "    bDescriptorType     %5u\n"
            "    wTotalLength       0x%04x\n"
            "    bNumInterfaces      %5u\n"
            "    bConfigurationValue %5u\n"
            "    iConfiguration      %5u %s\n"
            "    bmAttributes         0x%02x\n"
            "      %s\n", p[0], p[1], le16 (p + 2), p[4], p[5], p[6], name, p[7],
            p[7] & 64 ? "Self Powered" : "(Bus Powered)");
    if (p[7] & 32)
        puts ("      Remote Wakeup");
    printf ("    MaxPower            %5umA\n", p[8] * (super ? 8 : 2));
}

static void
interface_desc (const unsigned char *p)
{
    const char *sub = label (p[5], p[6], -1);
    const char *protocol = label (p[5], p[6], p[7]);
    printf ("    Interface Descriptor:\n"
            "      bLength             %5u\n"
            "      bDescriptorType     %5u\n"
            "      bInterfaceNumber    %5u\n"
            "      bAlternateSetting   %5u\n"
            "      bNumEndpoints       %5u\n"
            "      bInterfaceClass     %5u %s\n"
            "      bInterfaceSubClass  %5u %s\n"
            "      bInterfaceProtocol  %5u %s\n"
            "      iInterface          %5u \n",
            p[0], p[1], p[2], p[3], p[4], p[5], label (p[5], -1, -1), p[6], sub, p[7], protocol, p[8]);
}

static void
tree_info (Device *d, int indent)
{
    if (verbose)
        printf ("%*sID %04x:%04x %s %s\n", indent, "", d->vid, d->pid, d->vendor, d->product);
    if (verbose > 1)
        printf ("%*s" USB_SYS "/%s  %s\n", indent, "", d->key, d->node);
}

static void
driver_name (const char *key, char *out, size_t size)
{
    char path[256], link[1024];
    snprintf (path, sizeof path, USB_SYS "/%s/driver", key);
    ssize_t n = readlink (path, link, sizeof link - 1);
    if (n < 0) {
        snprintf (out, size, "[none]");
        return;
    }
    link[n] = 0;
    const char *slash = strrchr (link, '/');
    snprintf (out, size, "%s", slash ? slash + 1 : link);
}

static void
tree (Device *d, int level, int port)
{
    char driver[128], key[128], ports[32] = "";
    int indent = level * 4;
    if (d->ports)
        snprintf (ports, sizeof ports, "/%dp", d->ports);
    if (!level) {
        snprintf (key, sizeof key, "%s/..", d->key);
        driver_name (key, driver, sizeof driver);
        printf ("/:  Bus %03d.Port 001: Dev %03d, Class=root_hub, Driver=%s%s, %sM\n",
                d->bus, d->num, driver, ports, d->speed);
        tree_info (d, 4);
    } else {
        int config = number (d->key, "bConfigurationValue", 10);
        int n = number (d->key, "bNumInterfaces", 10);
        for (int i = 0; i < n && i < 256; i++) {
            snprintf (key, sizeof key, "%s:%d.%d", d->key, config, i);
            driver_name (key, driver, sizeof driver);
            printf ("%*s|__ Port %03d: Dev %03d, If %d, Class=%s, Driver=%s%s, %sM\n",
                    indent, "", port, d->num, i, label (number (key, "bInterfaceClass", 16), -1, -1),
                    driver, ports, d->speed);
            tree_info (d, indent + 4);
        }
    }
    for (int i = 1; i <= d->ports && i <= 255 && level < 7; i++) {
        if (level)
            snprintf (key, sizeof key, "%s.%d", d->key, i);
        else
            snprintf (key, sizeof key, "%d-%d", d->bus, i);
        for (size_t j = 0; j < count; j++)
            if (!strcmp (devices[j].key, key))
                tree (&devices[j], level + 1, i);
    }
}

static void
device_desc (Device *d, const unsigned char *p)
{
    printf ("Device Descriptor:\n"
            "  bLength             %5u\n"
            "  bDescriptorType     %5u\n"
            "  bcdUSB              %2x.%02x\n"
            "  bDeviceClass        %5u %s\n"
            "  bDeviceSubClass     %5u %s\n"
            "  bDeviceProtocol     %5u %s\n"
            "  bMaxPacketSize0     %5u\n"
            "  idVendor           0x%04x %s\n"
            "  idProduct          0x%04x %s\n"
            "  bcdDevice           %2x.%02x\n"
            "  iManufacturer       %5u %s\n"
            "  iProduct            %5u %s\n"
            "  iSerial             %5u %s\n"
            "  bNumConfigurations  %5u\n",
            p[0], p[1], p[3], p[2], p[4],
            label (p[4], -1, -1), p[5], label (p[4], p[5], -1),
            p[6], label (p[4], p[5], p[6]), p[7], le16 (p + 8), *d->vendor ? d->vendor : d->manufacturer,
            le16 (p + 10), *d->product ? d->product : d->model,
            p[13], p[12], p[14], d->manufacturer, p[15], d->model, p[16], d->serial, p[17]);
}

static void
hid (const unsigned char *p)
{
    printf ("        HID Device Descriptor:\n"
            "          bLength             %5u\n"
            "          bDescriptorType     %5u\n"
            "          bcdHID              %2x.%02x\n"
            "          bCountryCode        %5u Not supported\n"
            "          bNumDescriptors     %5u\n", p[0], p[1], p[3], p[2], p[4], p[5]);
    for (int i = 0; i < p[5] && 9 + i * 3 <= p[0]; i++)
        printf ("          bDescriptorType     %5u (null)\n"
                "          wDescriptorLength   %5u\n", p[6+i*3], le16 (p+7+i*3));
    puts ("          Report Descriptors: \n            ** UNAVAILABLE **");
}

/* Read-only USB requests. Keep device access separate from parsing the
   descriptor stream, which sysfs also exposes to unprivileged users. */
static int
control (int fd, int type, int request, int value, int index, void *data, int length)
{
    struct usbdevfs_ctrltransfer transfer = {
        .bRequestType = type, .bRequest = request, .wValue = value,
        .wIndex = index, .wLength = length, .timeout = 1000, .data = data
    };
    return ioctl (fd, USBDEVFS_CONTROL, &transfer);
}

static void
status_desc (int fd, int super)
{
    unsigned char data[2];
    if (control (fd, 0x80, 0, 0, 0, data, sizeof data) != 2)
        return;
    unsigned flags = le16 (data);
    printf ("Device Status:     0x%04x\n", flags);
    puts (flags & 1 ? "  Self Powered" : "  (Bus Powered)");
    if (flags & 2)
        puts ("  Remote Wakeup Enabled");
    if (super && (flags & 4))
        puts ("  U1 Enabled");
    if (super && (flags & 8))
        puts ("  U2 Enabled");
}

static void
hub_desc (int fd, int super)
{
    unsigned char data[256];
    int n = control (fd, 0xa0, 6, super ? 0x2a00 : 0x2900, 0, data, sizeof data);
    if (n < (super ? 12 : 9))
        return;
    unsigned flags = le16 (data + 3);
    printf ("Hub Descriptor:\n"
            "  bLength             %3u\n"
            "  bDescriptorType     %3u\n"
            "  nNbrPorts           %3u\n"
            "  wHubCharacteristic 0x%04x\n", data[0], data[1], data[2], flags);
    puts (flags & 2 ? "    No power switching (usb 1.0)" :
          flags & 1 ? "    Per-port power switching" : "    Ganged power switching");
    if (flags & 4)
        puts ("    Compound device");
    puts (flags & 16 ? "    No overcurrent protection" :
          flags & 8 ? "    Per-port overcurrent protection" : "    Ganged overcurrent protection");
    if (!super)
        printf ("    TT think time %u FS bits\n", 8 * (1 + ((flags >> 5) & 3)));
    printf ("  bPwrOn2PwrGood      %3u * 2 milli seconds\n"
            "  bHubContrCurrent    %3u milli Ampere\n", data[5], data[6]);
    int bitmap = 1 + data[2] / 8, offset = super ? 10 : 7;
    if (super) {
        printf ("  bHubDecLat        %3u.%u micro seconds\n"
                "  wHubDelay           %3u nano seconds\n", data[7] / 10, data[7] % 10, le16 (data + 8));
    }
    for (int j = 0; j < (super ? 1 : 2); j++) {
        printf ("  %-18s", j ? "PortPwrCtrlMask" : "DeviceRemovable");
        for (int i = 0; i < bitmap && offset < n; i++)
            printf (" 0x%02x", data[offset++]);
        putchar ('\n');
    }
    puts (" Hub Port Status:");
    for (int port = 1; port <= data[2]; port++) {
        unsigned char state[4];
        if (control (fd, 0xa3, 0, 0, port, state, 4) != 4)
            break;
        unsigned bits = le16 (state);
        printf ("   Port %d: %04x.%04x", port, le16 (state+2), bits);
        if (super) {
            static const char *const states[] = {
                "U0", "U1", "U2", "U3", "Disabled", "Rx.Detect", "Inactive", "Polling",
                "Recovery", "Hot Reset", "Compliance", "Loopback", "Reserved", "Reserved", "Reserved", "Resume"
            };
            if (!(bits & 0x1c00))
                printf (" 5Gbps");
            if (bits & 512)
                printf (" power");
            printf (" %s", states[(bits >> 5) & 15]);
        } else {
            if (bits & 1024)
                printf (" highspeed");
            if (bits & 512)
                printf (" lowspeed");
            if (bits & 256)
                printf (" power");
            if (bits & 4)
                printf (" suspend");
        }
        if (bits & 2)
            printf (" enable");
        if (bits & 1)
            printf (" connect");
        putchar ('\n');
    }
}

static const char *const speeds[] = {
    "Low Speed (1.5Mbps)", "Full Speed (12Mbps)", "High Speed (480Mbps)",
    "SuperSpeed (5Gbps)", "SuperSpeed Plus (10Gbps)", "SuperSpeed Plus (20Gbps)"
};

static void
qualifier (int fd)
{
    unsigned char p[10];
    if (control (fd, 0x80, 6, 0x0600, 0, p, sizeof p) != 10 || p[1] != 6) {
        if (verbose > 1)
            fputs ("can't get device qualifier: Resource temporarily unavailable\n", stderr);
        return;
    }
    printf ("Device Qualifier (for other device speed):\n"
            "  bLength             %5u\n"
            "  bDescriptorType     %5u\n"
            "  bcdUSB              %2x.%02x\n"
            "  bDeviceClass        %5u %s\n"
            "  bDeviceSubClass     %5u %s\n"
            "  bDeviceProtocol     %5u %s\n"
            "  bMaxPacketSize0     %5u\n"
            "  bNumConfigurations  %5u\n",
            p[0], p[1], p[3], p[2], p[4], label (p[4], -1, -1),
            p[5], label (p[4], p[5], -1), p[6], label (p[4], p[5], p[6]), p[7], p[8]);
}

static void
capabilities (int fd)
{
    unsigned char buf[4096];
    if (control (fd, 0x80, 6, 0x0f00, 0, buf, 5) != 5)
        return;
    unsigned length = le16 (buf + 2);
    if (length < 5 || length > sizeof buf ||
        control (fd, 0x80, 6, 0x0f00, 0, buf, length) != (int) length || buf[0] != 5)
        return;
    printf ("Binary Object Store Descriptor:\n"
            "  bLength             %5u\n"
            "  bDescriptorType     %5u\n"
            "  wTotalLength       0x%04x\n"
            "  bNumDeviceCaps      %5u\n", buf[0], buf[1], length, buf[4]);
    for (unsigned pos = 5; pos + 3 <= length; ) {
        const unsigned char *p = buf + pos;
        if (p[0] < 3 || pos + p[0] > length)
            break;
        pos += p[0];
        if (p[2] != 3 || p[0] < 10)
            continue;
        printf ("  SuperSpeed USB Device Capability:\n"
                "    bLength             %5u\n"
                "    bDescriptorType     %5u\n"
                "    bDevCapabilityType  %5u\n"
                "    bmAttributes         0x%02x\n"
                "    wSpeedsSupported   0x%04x\n", p[0], p[1], p[2], p[3], le16 (p+4));
        for (int i = 0; i < 4; i++)
            if (p[4] & (1 << i))
                printf ("      Device can operate at %s\n", speeds[i]);
        printf ("    bFunctionalitySupport%4u\n", p[6]);
        if (p[6] < 4)
            printf ("      Lowest fully-functional device speed is %s\n", speeds[p[6]]);
        printf ("    bU1DevExitLat       %5u micro seconds\n"
                "    bU2DevExitLat       %5u micro seconds\n", p[7], le16 (p+8));
    }
}

static void
details (Device *d)
{
    char path[128];
    snprintf (path, sizeof path, USB_SYS "/%s/descriptors", d->key);
    FILE *f = fopen (path, "rb");
    if (!f)
        return;
    int fd = open (d->node, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        fprintf (stderr, "Couldn't open device, some information will be missing\n");
    static const char *const rates[] = { "1.5", "12", "480", "5000", "10000", "20000" };
    for (size_t i = 0; i < sizeof rates / sizeof *rates; i++)
        if (!strcmp (rates[i], d->speed))
            printf ("Negotiated speed: %s\n", speeds[i]);
    char config[256] = "";
    if (fd >= 0)
        attribute (d->key, "configuration", config, sizeof config);
    unsigned char p[256];
    int super = 0, cls = 0;
    while (fread (p, 1, 2, f) == 2 && p[0] >= 2 &&
           fread (p + 2, 1, p[0] - 2, f) == (size_t) p[0] - 2) {
        switch (p[1]) {
        case 1:
            if (p[0] >= 18) {
                super = p[3] >= 3;
                device_desc (d, p);
            }
            break;
        case 2:
            if (p[0] >= 9)
                configuration (p, super, p[6] ? config : "");
            break;
        case 4:
            if (p[0] >= 9) {
                cls = p[5];
                interface_desc (p);
            }
            break;
        case 5:
            if (p[0] >= 7)
                endpoint (p);
            break;
        case 48:
            if (p[0] >= 6)
                printf ("        bMaxBurst           %5u\n", p[2]);
            break;
        case 33:
            if (cls == 3 && p[0] >= 6)
                hid (p);
            break;
        }
    }
    fclose (f);
    if (fd >= 0) {
        if (super)
            capabilities (fd);
        else
            qualifier (fd);
        if (verbose > 1 && control (fd, 0x80, 6, 0x0a00, 0, p, 4) != 4)
            fputs ("can't get debug descriptor: Resource temporarily unavailable\n", stderr);
        if (d->ports)
            hub_desc (fd, super);
        status_desc (fd, super);
        close (fd);
    }
}

static void
usb_main (int argc, char **argv)
{
    static const struct bos_longopt opts[] = {
        { "version", 0, 'V' }, { "verbose", 0, 'v' }, { "tree", 0, 't' },
        { "help", 0, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, bad = 0, help = 0, topology = 0;
    int bus = -1, num = -1, vid = -1, pid = -1;
    const char *node = NULL;
    (void) argc;
    (void) argv;
    bos_getopt_init (&g, prog, "vts:d:D:p:P:Vh", opts, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *arg = g.optarg, *sep;
        switch (c) {
        case 'V': puts ("lsusb (usbutils) 018"); return;
        case 'h': help = 1; break;
        case 't': topology = 1; break;
        case 'v': verbose++; break;
        case 'D': node = arg; break;
        case 's':
            sep = strchr (arg, ':');
            if (sep && sep != arg)
                bus = strtol (arg, NULL, 10);
            if (sep)
                arg = sep + 1;
            if (*arg)
                num = strtol (arg, NULL, 10);
            break;
        case 'd':
            sep = strchr (arg, ':');
            if (!sep)
                bad = 1;
            else {
                if (sep != arg)
                    vid = strtol (arg, NULL, 16);
                if (sep[1])
                    pid = strtol (sep + 1, NULL, 16);
            }
            break;
        default: bad = 1; break;
        }
    }
    if (bad || help || g.noperands) {
        usage (stderr);
        _exit (bad || (!help && g.noperands));
    }
    enumerate ();
    int ids = names ();
    if (!access ("/usr/lib/udev/hwdb.bin", R_OK) || !access ("/etc/udev/hwdb.bin", R_OK)) {
        if (count && (!topology || verbose))
            hwdb_names ();
        if (topology || verbose || node)
            class_names ();
    } else if (!ids)
        fputs ("unable to initialize usb spec", stderr);
    if (topology) {
        for (size_t i = 0; i < count; i++)
            if (!strncmp (devices[i].key, "usb", 3))
                tree (&devices[i], 0, 0);
        return;
    }
    int found = 0;
    for (size_t i = 0; i < count; i++) {
        Device *d = &devices[i];
        if (node) {
            struct stat a, b;
            if (stat (node, &a) || !S_ISCHR (a.st_mode) || stat (d->node, &b) || a.st_rdev != b.st_rdev)
                continue;
            printf ("Device: ID ");
        } else {
            if ((bus != -1 && d->bus != bus) || (num != -1 && d->num != num) ||
                (vid != -1 && d->vid != vid) || (pid != -1 && d->pid != pid))
                continue;
            printf ("%sBus %03d Device %03d: ID ", verbose ? "\n" : "", d->bus, d->num);
        }
        printf ("%04x:%04x %s %s\n", d->vid, d->pid, *d->vendor ? d->vendor : d->manufacturer,
                *d->product ? d->product : d->model);
        if (verbose || node)
            details (d);
        found = 1;
    }
    if (!found) {
        if (node)
            fprintf (stderr, "Cannot open %s\n", node);
        _exit (1);
    }

}

int
lsusb_builtin (WORD_LIST *list)
{
    words = list;
    prog = bos_shim_prog_name ("lsusb");
    return bos_run_apart_output (list, usb_main);
}

struct builtin lsusb_struct = {
    "lsusb", lsusb_builtin, BUILTIN_ENABLED, lsusb_doc, "lsusb [options]...", 0
};
