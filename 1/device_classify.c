/*
 * nDPI 4.14 Enhanced Demo: Device and OS Fingerprinting via Metadata Analysis
 * Features:
 * - Captures DHCP REQUEST, DNS REQUEST, TLS CLIENT HELLO, HTTP REQUEST
 * - Extracts HOSTNAME, DOMAIN, SNI, USER-AGENT, OS signature, and device hints
 * - Attempts to fingerprint Device Type (Phone, PC, IoT, etc.) and OS (Windows, iOS, etc.)
 * - Confidence score (0-100) based on matching heuristics
 */
#define _GNU_SOURCE 1

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <getopt.h>

#include <pcap.h>
#include <ndpi_main.h>
#include <ndpi_api.h>
#include <arpa/inet.h>

enum { LOG_NULL = 0, LOG_ERROR, LOG_INFO, LOG_DEBUG, LOG_ALL };

uint32_t LOG_LEVEL = LOG_ERROR;

#define PRINT_LOG(LEVEL, FMT, ...)                                                   \
    do {                                                                             \
        if (LOG_LEVEL >= LEVEL) {                                                    \
            fprintf(stderr, "(%s:%d) " FMT "\n", __func__, __LINE__, ##__VA_ARGS__); \
        }                                                                            \
    } while (0)

#define PRINT_FMT printf

#define PRINT_DEBUG(FMT, ...) PRINT_LOG(LOG_DEBUG, FMT, ##__VA_ARGS__)
#define PRINT_INFO(FMT, ...) PRINT_LOG(LOG_INFO, FMT, ##__VA_ARGS__)
#define PRINT_ERROR(FMT, ...) PRINT_LOG(LOG_ERROR, FMT, ##__VA_ARGS__)

#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif
#define ETH_ADDRSTRLEN 17
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define ARRAY_SIZE(_array) (sizeof(_array) / sizeof(_array[0]))

#define PCAP_SNAP_LEN 1536
#define PCAP_PROMISC 1
#define PCAP_READ_TIMEOUT 1000
#define PCAP_ERRBUF_SIZE 256
#define PCAP_FILTER "tcp or udp"
// #define PCAP_FILTER "(tcp or udp) and inbound"

typedef enum {
    SIGNATURE_OS_TYPE_UNKNOWN = 0,
    SIGNATURE_OS_TYPE_WINDOWS,
    SIGNATURE_OS_TYPE_MACOS,
    SIGNATURE_OS_TYPE_LINUX,
    SIGNATURE_OS_TYPE_ANDROID,
    SIGNATURE_OS_TYPE_IOS,
    SIGNATURE_OS_TYPE_MAX
} signature_os_type_e;
char *SIGNATURE_OS_TYPE_NAME_BUFF[SIGNATURE_OS_TYPE_MAX] = {
    [SIGNATURE_OS_TYPE_UNKNOWN] = "Unknown", [SIGNATURE_OS_TYPE_WINDOWS] = "Windows",
    [SIGNATURE_OS_TYPE_MACOS] = "MacOS",     [SIGNATURE_OS_TYPE_LINUX] = "Linux",
    [SIGNATURE_OS_TYPE_ANDROID] = "Android", [SIGNATURE_OS_TYPE_IOS] = "iOS"};
#define SIGNATURE_OS_TYPE_NAME(_os) SIGNATURE_OS_TYPE_NAME_BUFF[_os]

typedef enum {
    SIGNATURE_DEVICE_TYPE_UNKNOWN = 0,
    SIGNATURE_DEVICE_TYPE_PC,
    SIGNATURE_DEVICE_TYPE_PHONE,
    SIGNATURE_DEVICE_TYPE_PAD,
    SIGNATURE_DEVICE_TYPE_TV,
    SIGNATURE_DEVICE_TYPE_NETWORK,
    SIGNATURE_DEVICE_TYPE_IOT,
    SIGNATURE_DEVICE_TYPE_WEAR,
    SIGNATURE_DEVICE_TYPE_MAX
} signature_device_type_e;
char *SIGNATURE_DEVICE_TYPE_NAME_BUFF[SIGNATURE_DEVICE_TYPE_MAX] = {
    [SIGNATURE_DEVICE_TYPE_UNKNOWN] = "Unknown", [SIGNATURE_DEVICE_TYPE_PC] = "PC",
    [SIGNATURE_DEVICE_TYPE_PHONE] = "Phone",     [SIGNATURE_DEVICE_TYPE_PAD] = "Pad",
    [SIGNATURE_DEVICE_TYPE_TV] = "TV",           [SIGNATURE_DEVICE_TYPE_NETWORK] = "Network",
    [SIGNATURE_DEVICE_TYPE_IOT] = "IOT",         [SIGNATURE_DEVICE_TYPE_WEAR] = "Wear"};
#define SIGNATURE_DEVICE_TYPE_NAME(_type) SIGNATURE_DEVICE_TYPE_NAME_BUFF[_type]

typedef enum {
    SIGNATURE_TYPE_DOMAIN,
    SIGNATURE_TYPE_HOSTNAME,
    SIGNATURE_TYPE_USERAGENT,
    SIGNATURE_TYPE_MAX
} signature_type_e;

#define ID2BIT(_id) (1 << _id)
#define BITMASK_SET(umask, ibit) ((umask) |= (1 << (ibit)))
#define BITMASK_IS_SET(umask, ibit) ((umask) & (1 << (ibit)))

#define SIGNATURE_MASK_HOSTNAME (ID2BIT(SIGNATURE_TYPE_HOSTNAME))
#define SIGNATURE_MASK_DOMAIN (ID2BIT(SIGNATURE_TYPE_DOMAIN))
#define SIGNATURE_MASK_USERAGENT (ID2BIT(SIGNATURE_TYPE_USERAGENT))

#define SIGNATURE_MASK_NAME (SIGNATURE_MASK_HOSTNAME | SIGNATURE_MASK_USERAGENT)
#define SIGNATURE_MASK_HTTP (SIGNATURE_MASK_DOMAIN | SIGNATURE_MASK_USERAGENT)
#define SIGNATURE_MASK_ALL (SIGNATURE_MASK_HOSTNAME | SIGNATURE_MASK_DOMAIN | SIGNATURE_MASK_USERAGENT)

#define SIGNATURE_CONFIDENCE_LEVEL 30
#define SIGNATURE_CONFIDENCE_ISVALID(_signature)                      \
    (((_signature->type != SIGNATURE_DEVICE_TYPE_UNKNOWN) &&          \
      (_signature->type_confidence >= SIGNATURE_CONFIDENCE_LEVEL)) || \
     ((_signature->os != SIGNATURE_OS_TYPE_UNKNOWN) && (_signature->os_confidence >= SIGNATURE_CONFIDENCE_LEVEL)))

typedef struct {
    char *keyword;
    signature_device_type_e type;
    signature_os_type_e os;
    uint32_t type_confidence;
    uint32_t os_confidence;
    uint32_t signature_type;
} signature_entry_t;

#define TICK_RESOLUTION 1000
#define WORKFLOW_TIMEOUT (1 * 60 * TICK_RESOLUTION) // 1 minutes
#define DEVICE_TIMEOUT (10 * 60 * TICK_RESOLUTION)  // 10 minutes
#define WORKFLOW_MAXSIZE 1024
#define DEVICE_MAXSIZE 1024
#define WORKFLOW_NAMELEN 128

// flow tracking
typedef struct ndpi_flow_info {
    u_int8_t in_detection;
    uint64_t last_seen_ms;
    u_int16_t eth_protocol;
    u_int8_t src_mac[ETH_ALEN]; /* source ether addr    */
    u_int8_t dst_mac[ETH_ALEN]; /* destination eth addr */
    u_int8_t ip_version;
    u_int8_t ip_protocol;
    u_int32_t src_ip;             /* network order */
    u_int32_t dst_ip;             /* network order */
    struct ndpi_in6_addr src_ip6; /* network order */
    struct ndpi_in6_addr dst_ip6; /* network order */
    u_int16_t src_port;           /* network order */
    u_int16_t dst_port;           /* network order */

    char src_macaddr[ETH_ADDRSTRLEN + 1];
    char dst_macaddr[ETH_ADDRSTRLEN + 1];
    char src_ipaddr[INET6_ADDRSTRLEN + 1];
    char dst_ipaddr[INET6_ADDRSTRLEN + 1];

    // char host_server_name[WORKFLOW_NAMELEN + 1];
    // char http_user_agent[WORKFLOW_NAMELEN + 1];
    // ndpi_protocol detected_protocol;
    struct ndpi_flow_struct ndpi_flow;
} ndpi_workflow_info_t;

typedef struct {
    u_int8_t in_detection;
    uint64_t last_seen_ms;
    uint32_t name_confidence;
    char name[WORKFLOW_NAMELEN + 1];
    char macaddr[ETH_ADDRSTRLEN + 1];
    char ipaddr[INET6_ADDRSTRLEN + 1];
    char ip6addr[INET6_ADDRSTRLEN + 1];
    signature_entry_t signature;
} device_entry_t;

// workflow main structure
typedef struct ndpi_workflow {
    bool dump_flush;
    char *dump_file;
    pcap_t *pcap_handle;
    struct ndpi_detection_module_struct *ndpi_struct;
    ndpi_workflow_info_t flow_root[WORKFLOW_MAXSIZE];
    uint32_t flow_count;
    uint64_t flow_timeout;
    device_entry_t device_root[DEVICE_MAXSIZE];
    uint32_t device_count;
    uint64_t device_timeout;
} ndpi_workflow_t;

ndpi_workflow_t G_WORKFLOW = {0};

static const signature_entry_t G_SIGNATURE_ENTRY[] = {
    {"AERO", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Alienware", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    // {"AMD", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 30, SIGNATURE_MASK_HOSTNAME},
    {"AORUS", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"ASUS", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 30, 30, SIGNATURE_MASK_HOSTNAME},
    {"Book", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 60, 60, SIGNATURE_MASK_HOSTNAME},
    {"Compaq", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Dell Inspiron", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Dell XPS", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Dell", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 30, 30, SIGNATURE_MASK_HOSTNAME},
    {"DESKTOP", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_NAME},
    {"EliteBook", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"GigaByte", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"HP Pavilion", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"HP", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 30, 30, SIGNATURE_MASK_HOSTNAME},
    {"IdeaPad", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    // {"Intel", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 30, SIGNATURE_MASK_NAME},
    {"LAPTOP", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_NAME},
    {"LEGION", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Lenovo", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 30, 30, SIGNATURE_MASK_HOSTNAME},
    {"Matebook", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Microsoft", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 90, SIGNATURE_MASK_NAME},
    {"MSI", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    // {"MSIE", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 90, SIGNATURE_MASK_USERAGENT},
    // {"Nvidia", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"PC", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 60, 60, SIGNATURE_MASK_HOSTNAME},
    {"Redmi Book", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"ROG", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Surface", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"ThinkBook", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"ThinkPad", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"TUF Gaming", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Windows", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 90, SIGNATURE_MASK_NAME},
    {"WindowsWechat", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 90, SIGNATURE_MASK_USERAGENT},
    {"Xbox", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 30, SIGNATURE_MASK_NAME},
    {"Xiaomi Book", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"Yoga", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_WINDOWS, 90, 60, SIGNATURE_MASK_HOSTNAME},
    {"iMac", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_MACOS, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"MAC OS", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_MACOS, 90, 90, SIGNATURE_MASK_NAME},
    {"MacBook", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_MACOS, 90, 90, SIGNATURE_MASK_NAME},
    {"Macintosh", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_MACOS, 90, 90, SIGNATURE_MASK_NAME},
    {"AMD64", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 90, 30, SIGNATURE_MASK_NAME},
    {"Chrome OS", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 90, 90, SIGNATURE_MASK_NAME},
    {"Chromebook", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 90, 90, SIGNATURE_MASK_NAME},
    {"ChromeOS", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 90, 90, SIGNATURE_MASK_NAME},
    {"Debian", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 90, 90, SIGNATURE_MASK_NAME},
    {"Linux", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 60, 90, SIGNATURE_MASK_HOSTNAME},
    {"Ubuntu", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 90, 90, SIGNATURE_MASK_NAME},
    {"X11", SIGNATURE_DEVICE_TYPE_PC, SIGNATURE_OS_TYPE_LINUX, 60, 60, SIGNATURE_MASK_HOSTNAME},
    {"Aarch64", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 60, SIGNATURE_MASK_NAME},
    {"Alipay", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 60, SIGNATURE_MASK_USERAGENT},
    {"Android", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 30, 60, SIGNATURE_MASK_HOSTNAME},
    {"api.weibo.cn", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"api.zhihu.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"Bilibili", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_USERAGENT},
    {"cloud.hihonor.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"ColorOS", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 30, 30, SIGNATURE_MASK_NAME},
    {"EMUI", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 30, 30, SIGNATURE_MASK_NAME},
    // {"extshort.weixin.qq.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"getui.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_DOMAIN},
    // {"googleapis.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"Honor", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"Huawei", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_USERAGENT},
    {"i.xiaomi.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"IQOO", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"jpush.cn", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_DOMAIN},
    {"m.baidu.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"m.jd.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"m.taobao.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"mdap.alipay.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"mdn.alipay.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"Meizu", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"mgw.alipay.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 60, SIGNATURE_MASK_DOMAIN},
    // {"MicroMessenger", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 60, SIGNATURE_MASK_USERAGENT},
    {"MIUI", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 30, 30, SIGNATURE_MASK_ALL},
    {"Mobile", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_NAME},
    {"Nubia", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"okhttp", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_USERAGENT},
    {"OnePlus", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"OneUI", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 30, 30, SIGNATURE_MASK_NAME},
    {"OPPO", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"OriginOS", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 30, 30, SIGNATURE_MASK_NAME},
    {"push.hihonor.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_DOMAIN},
    {"push.meizu.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_DOMAIN},
    {"push.oppomobile.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_DOMAIN},
    {"push.vivo.com.cn", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_DOMAIN},
    {"Realme", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"Samsung", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 30, SIGNATURE_MASK_HOSTNAME},
    {"VIVO", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    // {"WeChat", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 30, SIGNATURE_MASK_HTTP},
    {"Xiaomi", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_USERAGENT},
    {"xmpush.xiaomi.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_DOMAIN},
    {"ZTE", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_ANDROID, 30, 30, SIGNATURE_MASK_HOSTNAME},
    {"iPhone", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_IOS, 90, 90, SIGNATURE_MASK_NAME},
    {"Phone", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_IOS, 90, 30, SIGNATURE_MASK_NAME},
    {"push.apple.com", SIGNATURE_DEVICE_TYPE_PHONE, SIGNATURE_OS_TYPE_IOS, 90, 90, SIGNATURE_MASK_DOMAIN},
    {"Tablet", SIGNATURE_DEVICE_TYPE_PAD, SIGNATURE_OS_TYPE_ANDROID, 90, 60, SIGNATURE_MASK_NAME},
    {"iPad", SIGNATURE_DEVICE_TYPE_PAD, SIGNATURE_OS_TYPE_IOS, 90, 90, SIGNATURE_MASK_NAME},
    {"Pad", SIGNATURE_DEVICE_TYPE_PAD, SIGNATURE_OS_TYPE_IOS, 90, 30, SIGNATURE_MASK_NAME},
    {"CCTV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_DOMAIN},
    {"Changhong", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_NAME},
    {"Google TV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"GoogleTV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"Hisense", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_NAME},
    {"Konka", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 60, 60, SIGNATURE_MASK_NAME},
    {"Redmi TV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"Skyworth", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"Smart TV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 60, SIGNATURE_MASK_NAME},
    {"SmartTV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 60, SIGNATURE_MASK_NAME},
    {"TCL", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"Thunderbird", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"TV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"Xiaomi TV", SIGNATURE_DEVICE_TYPE_TV, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_HOSTNAME},
    {"Cisco", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 60, SIGNATURE_MASK_NAME},
    {"DLink", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 60, SIGNATURE_MASK_NAME},
    {"D-Link", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 60, SIGNATURE_MASK_NAME},
    {"Linksys", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 60, SIGNATURE_MASK_NAME},
    {"Netgear", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 60, SIGNATURE_MASK_NAME},
    {"OpenWrt", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 90, SIGNATURE_MASK_NAME},
    {"TPLINK", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 60, SIGNATURE_MASK_NAME},
    {"TP-LINK", SIGNATURE_DEVICE_TYPE_NETWORK, SIGNATURE_OS_TYPE_LINUX, 90, 60, SIGNATURE_MASK_NAME},
    {"MI Band", SIGNATURE_DEVICE_TYPE_WEAR, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Watch", SIGNATURE_DEVICE_TYPE_WEAR, SIGNATURE_OS_TYPE_ANDROID, 90, 30, SIGNATURE_MASK_ALL},
    {"Wear OS", SIGNATURE_DEVICE_TYPE_WEAR, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"WearOS", SIGNATURE_DEVICE_TYPE_WEAR, SIGNATURE_OS_TYPE_ANDROID, 90, 90, SIGNATURE_MASK_NAME},
    {"Apple Watch", SIGNATURE_DEVICE_TYPE_WEAR, SIGNATURE_OS_TYPE_IOS, 90, 60, SIGNATURE_MASK_NAME},
    {"Alexa", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Aqara", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_ALL},
    {"BroadLink", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_ALL},
    {"Echo", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"ESP32", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"ESP8266", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Espressif", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Gree", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Home Assistant", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"HomeAssistant", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Midea", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"MiHome", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Mijia", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"MQTT", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_ALL},
    {"Philips Hue", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Sonoff", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Tuya", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_NAME},
    {"Yeelight", SIGNATURE_DEVICE_TYPE_IOT, SIGNATURE_OS_TYPE_UNKNOWN, 90, 30, SIGNATURE_MASK_ALL},
};
#define G_SIGNATURE_ENTRY_NUM (sizeof(G_SIGNATURE_ENTRY) / sizeof(signature_entry_t))

#define is_letter isalpha
static char *wordcasestr(const char *texts, const char *words) {
    size_t wlen = strlen(words);
    size_t tlen = strlen(texts);
    const char *p = texts;
    const char *w = words;
    const char *s = NULL;
    size_t i = 0;

    if ((texts == NULL) || (words == NULL)) {
        return NULL;
    }

    while (*p) {
        if ((tolower(*p) == tolower(*w)) && ((p == words) || (!is_letter(*(p - 1))))) {
            i = 0;
            s = p;

            while ((i < wlen) && (i < tlen) && (tolower(p[i]) == tolower(w[i]))) {
                i++;
            }

            if ((i == wlen) && (!is_letter(p[i]))) {
                return (char *)s;
            }
        }
        p++;
    }

    return NULL;
}

static uint64_t get_timestamp(void) {
    struct timeval tv = {0};
    gettimeofday(&tv, NULL);
    return ((uint64_t)(tv.tv_sec) * TICK_RESOLUTION + (uint64_t)(tv.tv_usec) / TICK_RESOLUTION);
}

#define ETH_NBYTES(a) (a)[0], (a)[1], (a)[2], (a)[3], (a)[4], (a)[5]
#define ETH_AFMTS "%02X:%02X:%02X:%02X:%02X:%02X"

static char *eth_ntoa(const uint8_t *addr, char *txt, size_t len) {
    if ((addr == NULL) || (txt == NULL)) {
        return NULL;
    }

    snprintf(txt, len, ETH_AFMTS, ETH_NBYTES(addr));
    return txt;
}

// 检查字符串是否以指定后缀结尾
static bool is_endwith(const char *text, const char *suffix) {
    size_t textlen = 0, suffixlen = 0;
    if ((text == NULL) || (suffix == NULL)) {
        return false;
    }
    textlen = strlen(text);
    suffixlen = strlen(suffix);
    if (suffixlen > textlen) {
        return false;
    }

    return (strncmp(text + textlen - suffixlen, suffix, suffixlen) == 0);
}

static bool is_validname(const char *name) {
    uint32_t i = 0;
    char *dot = NULL;
    const char *root_domain[] = {"arpa", "local", "word", "localhost", "com", "net", "org",
                                 "info", "cn",    "us",   "uk",        "tv",  "io"};

    if (name == NULL) {
        return false;
    }
    if (name[0] == '\0') {
        return false;
    }
    if ((name[0] == '*') || (name[0] == '?') || (isspace(name[0]))) {
        return false;
    }
#if 0
    if (!isprint(name[0])) {
        PRINT_DEBUG("Invalid hostname [%s], isn't printable", name);
        return false;
    }
#endif
    dot = strrchr(name, '.');
    if ((dot != NULL) && (*(dot + 1) != '\0')) {
        dot += 1;
        for (i = 0; i < ARRAY_SIZE(root_domain); i++) {
            if (strcasecmp(root_domain[i], dot) == 0) {
                PRINT_INFO("Invalid hostname [%s], end with [%s]", name, dot);
                return false;
            }
        }
    }
    return true;
}

#define HOSTSERVERNAME_IS_DOMAIN(_protocol) \
    (((_protocol) == NDPI_PROTOCOL_DNS) || ((_protocol) == NDPI_PROTOCOL_TLS) || ((_protocol) == NDPI_PROTOCOL_HTTP))

static bool is_hostname(uint32_t protocol, const char *hostname) {
    uint32_t i = 0;
    char *dot = NULL;
    const char *root_domain[] = {"com", "net", "org", "info", "cn", "us", "uk", "tv", "io"};

    if ((hostname == NULL) || (hostname[0] == '\0')) {
        return false;
    }

    if (HOSTSERVERNAME_IS_DOMAIN(protocol)) {
        return false;
    }

    dot = strrchr(hostname, '.');
    if ((dot != NULL) && (*(dot + 1) != '\0')) {
        dot += 1;
        for (i = 0; i < ARRAY_SIZE(root_domain); i++) {
            if (strcasecmp(root_domain[i], dot) == 0) {
                PRINT_INFO("Invalid hostname [%s], end with [%s]", hostname, dot);
                return false;
            }
        }
    }
    return true;
}

static char *devicename_get(uint32_t protocol, const char *hostname, uint32_t *confidence) {
    const char *name = NULL;
    uint32_t level = 0;
    switch (protocol) {
        case NDPI_PROTOCOL_DHCP:
            name = hostname;
            level = 100;
            break;
        // case NDPI_PROTOCOL_DNS:
        // case NDPI_PROTOCOL_TLS:
        // case NDPI_PROTOCOL_HTTP:
        case NDPI_PROTOCOL_MDNS:
        case NDPI_PROTOCOL_NETBIOS:
        case NDPI_PROTOCOL_SMBV1:
        case NDPI_PROTOCOL_LLMNR:
            if (is_validname(hostname)) {
                name = hostname;
                level = 50;
            }
            break;
        default:
            break;
    }
    if (confidence != NULL) {
        *confidence = level;
    }
    return name;
}

static int device_signature(signature_entry_t *device, const char *info, uint32_t type) {
    int ret = 0;
    uint32_t i = 0;
    signature_entry_t *entry = NULL;
    if ((info != NULL) && (device != NULL)) {
        PRINT_DEBUG("device signature by info [%s], type [%u]!", info, type);
        for (i = 0; i < G_SIGNATURE_ENTRY_NUM; i++) {
            entry = &(G_SIGNATURE_ENTRY[i]);
            if (!BITMASK_IS_SET(entry->signature_type, type)) {
                PRINT_DEBUG("Signature type[0X%02X], type[%u], is not matched!", entry->signature_type, type);
                continue;
            }
            if (wordcasestr(info, entry->keyword) != NULL) {
                PRINT_DEBUG("New signature by keyword[%s]!", entry->keyword);
                if (device->type != entry->type) {
                    if (entry->type_confidence >= device->type_confidence) {
                        device->type = entry->type;
                        device->type_confidence = entry->type_confidence;
                        BITMASK_SET(device->signature_type, type);
                        PRINT_DEBUG("Device signature type[%s][%u], signature mask[0X%02X]!",
                                    SIGNATURE_DEVICE_TYPE_NAME(device->type), device->type_confidence,
                                    device->signature_type);
                        ret += 1;
                    }
                } else {
                    PRINT_DEBUG("Signature type[0X%02X], type[%u], is new [%d]!", device->signature_type, type,
                                !BITMASK_IS_SET(device->signature_type, type));
                    if (!BITMASK_IS_SET(device->signature_type, type)) {
                        device->type_confidence += entry->type_confidence;
                        device->type_confidence = (device->type_confidence > 100) ? 100 : device->type_confidence;
                        PRINT_DEBUG("Update signature type[%s][%u]!", SIGNATURE_DEVICE_TYPE_NAME(device->type),
                                    device->type_confidence);
                        ret += 1;
                    }
                }

                if ((entry->os != device->os)) {
                    if (entry->os_confidence >= device->os_confidence) {
                        device->os = entry->os;
                        device->os_confidence = entry->os_confidence;
                        BITMASK_SET(device->signature_type, type);
                        PRINT_DEBUG("Device signature os[%s][%u], signature mask[0X%02X]!",
                                    SIGNATURE_OS_TYPE_NAME(device->os), device->os_confidence, device->signature_type);
                        ret += 1;
                    }
                } else {
                    PRINT_DEBUG("Signature type[0X%02X], type[%u], is new [%d]!", device->signature_type, type,
                                !BITMASK_IS_SET(device->signature_type, type));
                    if (!BITMASK_IS_SET(device->signature_type, type)) {
                        device->os_confidence += entry->os_confidence;
                        device->os_confidence = (device->os_confidence > 100) ? 100 : device->os_confidence;
                        PRINT_DEBUG("Update signature os[%s][%u]!", SIGNATURE_OS_TYPE_NAME(device->os),
                                    device->os_confidence);
                        ret += 1;
                    }
                }
            }
        }
    }
    return ret;
}

static device_entry_t *device_entry_new(device_entry_t *device, device_entry_t *devinfo) {
    if (device == NULL) {
        device = (device_entry_t *)malloc(sizeof(device_entry_t));
    }
    if ((device == NULL) || (devinfo == NULL)) {
        PRINT_ERROR("Failed to allocate memory for device!");
        return NULL;
    }
    memcpy(device, devinfo, sizeof(device_entry_t));
    device->in_detection = 1;
    return device;
}

static device_entry_t *device_entry_search(ndpi_workflow_t *work_flow, device_entry_t *devinfo) {
    uint32_t idx = 0, jdx = 0;
    uint32_t idx_timeout = DEVICE_MAXSIZE;
    uint32_t idx_blank = DEVICE_MAXSIZE;
    uint64_t time_ms = 0;
    device_entry_t *device = NULL;
    if ((work_flow == NULL) || (devinfo == NULL)) {
        return NULL;
    }

    PRINT_DEBUG("device count[%u]", work_flow->device_count);
    time_ms = get_timestamp();
    for (idx = 0; idx < work_flow->device_count && idx < DEVICE_MAXSIZE; idx++) {
        device = &(work_flow->device_root[idx]);
        PRINT_DEBUG("Device index[%u], macaddr[%s], ipaddr[%s], ip6addr[%s], name[%s], type[%s][%u], os[%s][%u] last "
                    "seen ms[%llu][%llu]",
                    idx, device->macaddr, device->ipaddr, device->ip6addr, device->name,
                    SIGNATURE_DEVICE_TYPE_NAME(device->signature.type), device->signature.type_confidence,
                    SIGNATURE_OS_TYPE_NAME(device->signature.os), device->signature.os_confidence, device->last_seen_ms,
                    time_ms);
        if ((time_ms > device->last_seen_ms) && ((time_ms - device->last_seen_ms) > work_flow->device_timeout)) {
            idx_timeout = idx;
        }
        if (!device->in_detection) {
            idx_blank = idx;
            continue;
        }
        if (strcasecmp(device->macaddr, devinfo->macaddr) != 0) {
            PRINT_DEBUG("Device macaddr[%s][%s] not match!", device->macaddr, devinfo->macaddr);
            continue;
        }

        // update last_seen_ms!!!
        device->last_seen_ms = devinfo->last_seen_ms;
        if (devinfo->ipaddr[0] != '\0') {
            memcpy(device->ipaddr, devinfo->ipaddr, sizeof(device->ipaddr));
        }
        if (devinfo->ip6addr[0] != '\0') {
            memcpy(device->ip6addr, devinfo->ip6addr, sizeof(device->ip6addr));
        }
        if ((devinfo->name[0] != '\0') && (devinfo->name_confidence >= device->name_confidence)) {
            memcpy(device->name, devinfo->name, sizeof(device->name));
            device->name_confidence = devinfo->name_confidence;
        }

        PRINT_DEBUG("Found existing device at [%u], macaddr[%s], ipaddr[%s], ip6addr[%s], name[%s], type[%s][%u], "
                    "os[%s][%u]",
                    idx, device->macaddr, device->ipaddr, device->ip6addr, device->name,
                    SIGNATURE_DEVICE_TYPE_NAME(device->signature.type), device->signature.type_confidence,
                    SIGNATURE_OS_TYPE_NAME(device->signature.os), device->signature.os_confidence);
        return device;
    }
    if ((idx_blank >= DEVICE_MAXSIZE) && (idx_timeout >= DEVICE_MAXSIZE)) {
        for (jdx = idx; jdx < DEVICE_MAXSIZE; idx++) {
            device = &(work_flow->device_root[jdx]);
            if (!device->in_detection) {
                idx_blank = jdx;
                break;
            }
            if ((time_ms > device->last_seen_ms) && ((time_ms - device->last_seen_ms) > work_flow->device_timeout)) {
                idx_timeout = jdx;
                break;
            }
        }
    }
    PRINT_DEBUG("Can't find existing device by src macaddr[%s], ipaddr[%s], ip6addr[%s], name[%s]", devinfo->macaddr,
                devinfo->ipaddr, devinfo->ip6addr, devinfo->name);

    PRINT_DEBUG("Device count[%u], timeout at [%u], blank at[%u]", work_flow->device_count, idx_timeout, idx_blank);
    if (idx_blank < DEVICE_MAXSIZE) {
        PRINT_DEBUG("Use blank device at [%u]", idx_blank);
        device = &(work_flow->device_root[idx_blank]);
        device = device_entry_new(device, devinfo);
        if (device == NULL) {
            PRINT_ERROR("Failed to allocate memory for device!");
            return NULL;
        }
        work_flow->device_count++;
        return device;
    }

    if (idx_timeout < DEVICE_MAXSIZE) {
        PRINT_INFO("Use timeout device at [%u]", idx_timeout);
        device = &(work_flow->device_root[idx_timeout]);
        device = device_entry_new(device, devinfo);
        if (device == NULL) {
            PRINT_ERROR("Failed to allocate memory for device!");
            return NULL;
        }
        // Don't need to increase flow count!!!
        return device;
    }

    PRINT_ERROR("No enough space for new device!");
    return NULL;
}

static void device_entry_dump(int signo) {
    uint32_t idx = 0;
    ndpi_workflow_t *work_flow = &G_WORKFLOW;
    device_entry_t *device = NULL;
    FILE *fp = NULL;

    if (work_flow->dump_file != NULL) {
        fp = fopen(work_flow->dump_file, "w+");
    }
    if (fp == NULL) {
        fp = stdout;
    }
    PRINT_INFO("Dump device info to [%s]", ((fp == stdout) ? "stdout" : work_flow->dump_file));
    fprintf(fp, "#|Macaddr|IPaddr|IP6addr|Name|Type|TypeConfidence|OS|OSConfidence\n");
    for (idx = 0; idx < work_flow->device_count && idx < DEVICE_MAXSIZE; idx++) {
        device = &(work_flow->device_root[idx]);
        fprintf(fp, "%u|%s|%s|%s|%s|%s|%u|%s|%u\n", idx, device->macaddr, device->ipaddr, device->ip6addr, device->name,
                SIGNATURE_DEVICE_TYPE_NAME(device->signature.type), device->signature.type_confidence,
                SIGNATURE_OS_TYPE_NAME(device->signature.os), device->signature.os_confidence);
    }
    if ((fp != stdout) && (fp != NULL)) {
        fclose(fp);
    }
}

static void ndpi_flow_info_free(ndpi_workflow_t *work_flow) {
    uint32_t idx = 0;
    ndpi_workflow_info_t *flow_info = NULL;
    if (work_flow != NULL) {
        for (idx = 0; idx < work_flow->flow_count && idx < WORKFLOW_MAXSIZE; idx++) {
            flow_info = &(work_flow->flow_root[idx]);
            ndpi_free_flow_data(&(flow_info->ndpi_flow));
        }
    }
}

static ndpi_workflow_info_t *ndpi_flow_info_new(ndpi_workflow_info_t *flow_info, ndpi_workflow_info_t *pktinfo) {
    struct ndpi_ipv6hdr *iph6 = NULL;
    struct ndpi_tcphdr *tcph = NULL;
    struct ndpi_udphdr *udph = NULL;
    if (flow_info == NULL) {
        flow_info = (ndpi_workflow_info_t *)malloc(sizeof(ndpi_workflow_info_t));
    }
    if ((flow_info == NULL) || (pktinfo == NULL)) {
        PRINT_ERROR("Failed to allocate memory for flow!");
        return NULL;
    }
    ndpi_free_flow_data(&(flow_info->ndpi_flow));
    memcpy(flow_info, pktinfo, sizeof(ndpi_workflow_info_t));
    flow_info->in_detection = 1;
    return flow_info;
}

static ndpi_workflow_info_t *ndpi_flow_info_search(ndpi_workflow_t *work_flow, ndpi_workflow_info_t *pktinfo) {
    uint32_t idx = 0, jdx = 0;
    uint32_t idx_timeout = WORKFLOW_MAXSIZE;
    uint32_t idx_blank = WORKFLOW_MAXSIZE;
    uint64_t time_ms = 0;
    ndpi_workflow_info_t *flow_info = NULL;
    if ((work_flow == NULL) || (pktinfo == NULL)) {
        return NULL;
    }

    PRINT_DEBUG("flow count[%u]", work_flow->flow_count);
    time_ms = get_timestamp();
    for (idx = 0; idx < work_flow->flow_count && idx < WORKFLOW_MAXSIZE; idx++) {
        flow_info = &(work_flow->flow_root[idx]);
        PRINT_DEBUG("flow index[%u], ipaddr[%s], dst ipaddr[%s], ip proto[%u], src port[%u], dst port[%u], last seen "
                    "ms[%llu][%llu]",
                    idx, flow_info->src_ipaddr, flow_info->dst_ipaddr, flow_info->ip_protocol, flow_info->src_port,
                    flow_info->dst_port, flow_info->last_seen_ms, time_ms);
        if ((time_ms > flow_info->last_seen_ms) && ((time_ms - flow_info->last_seen_ms) > work_flow->flow_timeout)) {
            idx_timeout = idx;
        }
        if (!flow_info->in_detection) {
            idx_blank = idx;
            continue;
        }
        if ((pktinfo->ip_version != flow_info->ip_version) || (pktinfo->ip_protocol != flow_info->ip_protocol) ||
            (pktinfo->src_port != flow_info->src_port) || (pktinfo->dst_port != flow_info->dst_port)) {
            PRINT_DEBUG("ip ver[%u][%u] or proto[%u][%u] or src port[%u][%u] or dst port[%u][%u] not match!",
                        flow_info->ip_version, pktinfo->ip_version, flow_info->ip_protocol, pktinfo->ip_protocol,
                        flow_info->src_port, pktinfo->src_port, flow_info->dst_port, pktinfo->dst_port);
            continue;
        }
        if (pktinfo->ip_version == 4) {
            if ((flow_info->src_ip != pktinfo->src_ip) || (flow_info->dst_ip != pktinfo->dst_ip)) {
                PRINT_DEBUG("src ipaddr[0x%08x][0x%08x] or dst ipaddr [0x%08x][0x%08x] not match!", flow_info->src_ip,
                            pktinfo->src_ip, flow_info->dst_ip, pktinfo->dst_ip);
                continue;
            }
        } else if (pktinfo->ip_version == 6) {
            if ((memcmp(&(flow_info->src_ip6), &(pktinfo->src_ip6), sizeof(flow_info->src_ip6)) != 0) &&
                (memcmp(&(flow_info->dst_ip6), &(pktinfo->dst_ip6), sizeof(flow_info->dst_ip6)) != 0)) {
                PRINT_DEBUG("src or dst ip6addr not match!");
                continue;
            }
        } else {
            PRINT_INFO("Unknown ip version[%u]", pktinfo->ip_version);
            continue;
        }

        PRINT_DEBUG(
            "Found existing flow at [%u], src ipaddr[%s], dst ipaddr[%s], proto[%u], src port[%u], dst port[%u]", idx,
            flow_info->src_ipaddr, flow_info->dst_ipaddr, flow_info->ip_protocol, flow_info->src_port,
            flow_info->dst_port);

        // update last_seen_ms!!!
        flow_info->last_seen_ms = pktinfo->last_seen_ms;
        return flow_info;
    }
    if ((idx_blank >= WORKFLOW_MAXSIZE) && (idx_timeout >= WORKFLOW_MAXSIZE)) {
        for (jdx = idx; jdx < WORKFLOW_MAXSIZE; idx++) {
            flow_info = &(work_flow->flow_root[jdx]);
            if (!flow_info->in_detection) {
                idx_blank = jdx;
                break;
            }
            if ((time_ms > flow_info->last_seen_ms) &&
                ((time_ms - flow_info->last_seen_ms) > work_flow->flow_timeout)) {
                idx_timeout = jdx;
                break;
            }
        }
    }
    PRINT_DEBUG("Can't find existing flow by src ipaddr[%s], dst ipaddr[%s], proto[%u], src port[%u], dst port[%u]",
                pktinfo->src_ipaddr, pktinfo->dst_ipaddr, pktinfo->ip_protocol, pktinfo->src_port, pktinfo->dst_port);

    PRINT_DEBUG("flow count[%u], timeout at [%u], blank at[%u]", work_flow->flow_count, idx_timeout, idx_blank);
    if (idx_blank < WORKFLOW_MAXSIZE) {
        PRINT_DEBUG("Use blank flow at [%u]", idx_blank);
        flow_info = &(work_flow->flow_root[idx_blank]);
        flow_info = ndpi_flow_info_new(flow_info, pktinfo);
        if (flow_info == NULL) {
            PRINT_ERROR("Failed to allocate memory for flow!");
            return NULL;
        }
        work_flow->flow_count++;
        return flow_info;
    }

    if (idx_timeout < WORKFLOW_MAXSIZE) {
        PRINT_INFO("Use timeout flow at [%u]", idx_timeout);
        flow_info = &(work_flow->flow_root[idx_timeout]);
        flow_info = ndpi_flow_info_new(flow_info, pktinfo);
        if (flow_info == NULL) {
            PRINT_ERROR("Failed to allocate memory for flow!");
            return NULL;
        }
        // Don't need to increase flow count!!!
        return flow_info;
    }

    PRINT_ERROR("No enough space for new flow!");
    return NULL;
}

static void packet_processing(struct ndpi_workflow *workflow, u_int8_t *packet, u_int16_t length, u_int64_t time_ms,
                              ndpi_workflow_info_t *pktinfo) {
    int ret = 0;
    ndpi_protocol detected_protocol = NDPI_PROTOCOL_NULL;
    ndpi_workflow_info_t *flow_info = NULL;
    struct ndpi_flow_struct *ndpi_flow = NULL;
    device_entry_t *device = NULL;
    device_entry_t devinfo = {0};
    signature_entry_t *signature = NULL;
    char protocol_name[128] = {0};
    uint32_t confidence = 0;
    char *devname = NULL;
    char *hostname = NULL;
    char *useragent = NULL;

    if ((workflow == NULL) || (packet == NULL) || (length == 0) || (pktinfo == NULL)) {
        return;
    }

    flow_info = ndpi_flow_info_search(workflow, pktinfo);
    if (flow_info == NULL) {
        PRINT_ERROR("Failed to allocate memory for flow!");
        return;
    }

    devinfo.last_seen_ms = pktinfo->last_seen_ms;
    strncpy(devinfo.macaddr, pktinfo->src_macaddr, sizeof(devinfo.macaddr) - 1);
    if (pktinfo->ip_version == 4) {
        strncpy(devinfo.ipaddr, pktinfo->src_ipaddr, sizeof(devinfo.ipaddr) - 1);
    } else {
        strncpy(devinfo.ip6addr, pktinfo->src_ipaddr, sizeof(devinfo.ip6addr) - 1);
    }

    ndpi_flow = &(flow_info->ndpi_flow);
    detected_protocol = ndpi_detection_process_packet(workflow->ndpi_struct, ndpi_flow, packet, length, time_ms, NULL);
    if (detected_protocol.proto.app_protocol != NDPI_PROTOCOL_UNKNOWN) {
        ndpi_protocol2name(workflow->ndpi_struct, detected_protocol, protocol_name, sizeof(protocol_name) - 1);
        hostname = ((ndpi_flow->host_server_name[0] != '\0') ? ndpi_flow->host_server_name : "(null)");
        useragent = (((ndpi_flow->http.user_agent != NULL) && (ndpi_flow->http.user_agent[0] != '\0'))
                         ? ndpi_flow->http.user_agent
                         : "(null)");
        PRINT_INFO("Detected packet protocol[%s], host/server name[%s], user-agent[%s] by src ipaddr[%s], dst "
                   "ipaddr[%s], proto[%u], src port[%u], dst port[%u]!",
                   protocol_name, hostname, useragent, pktinfo->src_ipaddr, pktinfo->dst_ipaddr, pktinfo->ip_protocol,
                   pktinfo->src_port, pktinfo->dst_port);

        devname = devicename_get(detected_protocol.proto.app_protocol, ndpi_flow->host_server_name, &confidence);
        if ((devname != NULL) && (confidence > 0)) {
            strncpy(devinfo.name, devname, sizeof(devinfo.name) - 1);
            devinfo.name_confidence = confidence;
            PRINT_INFO("Detected device name[%s][%u]", devinfo.name, devinfo.name_confidence);
        }
        device = device_entry_search(workflow, &devinfo);
        if (device == NULL) {
            PRINT_ERROR("Failed to allocate memory for device!");
            return;
        }
        signature = &(device->signature);
        if (ndpi_flow->host_server_name[0] != '\0') {
            ret += device_signature(signature, ndpi_flow->host_server_name,
                                    (is_hostname(detected_protocol.proto.app_protocol, ndpi_flow->host_server_name)
                                         ? SIGNATURE_TYPE_HOSTNAME
                                         : SIGNATURE_TYPE_DOMAIN));
        }
        if (ndpi_flow->http.user_agent != NULL && ndpi_flow->http.user_agent[0] != '\0') {
            ret += device_signature(signature, ndpi_flow->http.user_agent, SIGNATURE_TYPE_USERAGENT);
        }
        if ((ret != 0) && (SIGNATURE_CONFIDENCE_ISVALID(signature))) {
            flow_info->in_detection = 0; // don't need to detect again
            PRINT_INFO("Device[%s][%s][%s][%s], Type[%s], OS[%s], Confidence[%u][%u]", device->name, device->macaddr,
                       device->ipaddr, device->ip6addr, SIGNATURE_DEVICE_TYPE_NAME(signature->type),
                       SIGNATURE_OS_TYPE_NAME(signature->os), signature->type_confidence, signature->os_confidence);
            if (G_WORKFLOW.dump_flush) {
                device_entry_dump(0);
            }
        } else {
            PRINT_DEBUG("Can't detect device[%s][%s][%s] type or os!", device->name, device->macaddr, device->ipaddr);
        }
        // PRINT_INFO("Un use flow, src ipaddr[%s], dst ipaddr[%s], proto[%u], src port[%u], dst port[%u]",
        //            flow_info->src_ipaddr, flow_info->dst_ipaddr, flow_info->ip_protocol, flow_info->src_port,
        //            flow_info->dst_port);
        // flow_info->in_detection = 0;
        // memset(flow_info, 0, sizeof(ndpi_workflow_info_t));
    } else {
        PRINT_DEBUG(
            "Can't detect packet protocol by src ipaddr[%s], dst ipaddr[%s], proto[%u], src port[%u], dst port[%u]",
            pktinfo->src_ipaddr, pktinfo->dst_ipaddr, pktinfo->ip_protocol, pktinfo->src_port, pktinfo->dst_port);
    }
}

// executed for each packet in the pcap file
static void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    ndpi_workflow_t *workflow = (ndpi_workflow_t *)args;
    ndpi_workflow_info_t pkt_info = {0};
    const struct ndpi_ethhdr *ethernet = NULL;
    const struct ndpi_iphdr *iph = NULL;
    struct ndpi_ipv6hdr *iph6 = NULL;
    struct ndpi_tcphdr *tcph = NULL;
    struct ndpi_udphdr *udph = NULL;
    int datalink_type = 0;

    /* lengths and offsets */
    u_int32_t eth_offset = 0;
    u_int16_t ip_offset = 0;
    u_int16_t ip_size = 0;
    u_int16_t tcp_offset = 0;
    u_int16_t tcp_size = 0;
    u_int64_t time_ms = 0;

    if ((workflow == NULL) || (header == NULL) || (packet == NULL)) {
        PRINT_ERROR("Invalid arguments");
        return;
    }

    /* setting time */
    time_ms = ((uint64_t)header->ts.tv_sec) * TICK_RESOLUTION + header->ts.tv_usec / TICK_RESOLUTION;
    pkt_info.last_seen_ms = time_ms;
    datalink_type = pcap_datalink(workflow->pcap_handle);
    // 20 for min iph and 8 for min UDP
    if (header->len < eth_offset + 28) {
        PRINT_ERROR("Too short packet [%u]", header->len);
        return; /* Too short */
    }

    if (datalink_type != DLT_EN10MB) {
        PRINT_ERROR("Unsupported packet type [%d]!", datalink_type);
        return;
    }

    /* IEEE 802.3 Ethernet - 1 */
    ethernet = (struct ndpi_ethhdr *)&packet[eth_offset];
    pkt_info.eth_protocol = ntohs(ethernet->h_proto);
    memcpy(pkt_info.src_mac, ethernet->h_source, sizeof(pkt_info.src_mac));
    memcpy(pkt_info.dst_mac, ethernet->h_dest, sizeof(pkt_info.dst_mac));
    eth_ntoa(pkt_info.src_mac, pkt_info.src_macaddr, sizeof(pkt_info.src_macaddr));
    eth_ntoa(pkt_info.dst_mac, pkt_info.dst_macaddr, sizeof(pkt_info.dst_macaddr));
    PRINT_DEBUG("Ethernet packet, src macaddr [%s], dst macaddr [%s], length [%u]", pkt_info.src_macaddr,
                pkt_info.dst_macaddr, header->len - eth_offset);

    if ((pkt_info.eth_protocol != ETH_P_IP) && (pkt_info.eth_protocol != ETH_P_IPV6)) {
        PRINT_ERROR("Not an IP packet, type [0x%04x]", pkt_info.eth_protocol);
        return;
    }

    ip_offset = sizeof(struct ndpi_ethhdr) + eth_offset;
    ip_size = header->len - ip_offset;
    iph = (struct ndpi_iphdr *)&packet[ip_offset];

    pkt_info.ip_version = iph->version;
    if (pkt_info.ip_version == 4) {
        /* Check and set IP header size and total packet length */
        if (header->len < ip_offset + sizeof(struct ndpi_iphdr)) { /* Too short for next IP header*/
            PRINT_ERROR("Too short packet [%u][%u] for next IP header!", header->len,
                        ip_offset + sizeof(struct ndpi_iphdr));
            return;
        }
        pkt_info.ip_protocol = iph->protocol;
        pkt_info.src_ip = iph->saddr;
        pkt_info.dst_ip = iph->daddr;
        inet_ntop(AF_INET, &(iph->saddr), pkt_info.src_ipaddr, sizeof(pkt_info.src_ipaddr));
        inet_ntop(AF_INET, &(iph->daddr), pkt_info.dst_ipaddr, sizeof(pkt_info.dst_ipaddr));
        tcp_offset = ((u_int16_t)iph->ihl * 4);
        tcp_size = ntohs(iph->tot_len);
        tcp_size = (tcp_size ? (tcp_size - tcp_offset) : (ip_size - tcp_offset));
        PRINT_DEBUG("IP packet, total length [%u], payload length [%u], payload offset [%u], src ipaddr [%s], dest "
                    "ipaddr [%s], payload protocol [%u]",
                    ip_size, tcp_size, tcp_offset, pkt_info.src_ipaddr, pkt_info.dst_ipaddr, pkt_info.ip_protocol);
    } else if (pkt_info.ip_version == 6) {
        if (header->len < ip_offset + sizeof(struct ndpi_ipv6hdr)) {
            PRINT_ERROR("Too short packet [%u][%u] for next IPv6 header", header->len,
                        ip_offset + sizeof(struct ndpi_ipv6hdr));
            return;
        }

        iph6 = (struct ndpi_ipv6hdr *)&packet[ip_offset];
        pkt_info.ip_protocol = iph6->ip6_hdr.ip6_un1_nxt;
        memcpy(&(pkt_info.src_ip6), &(iph6->ip6_src), sizeof(pkt_info.src_ip6));
        memcpy(&(pkt_info.dst_ip6), &(iph6->ip6_dst), sizeof(pkt_info.dst_ip6));
        inet_ntop(AF_INET6, &(iph6->ip6_src), pkt_info.src_ipaddr, sizeof(pkt_info.src_ipaddr));
        inet_ntop(AF_INET6, &(iph6->ip6_dst), pkt_info.dst_ipaddr, sizeof(pkt_info.dst_ipaddr));
        tcp_offset = sizeof(struct ndpi_ipv6hdr);
        tcp_size = ntohs(iph6->ip6_hdr.ip6_un1_plen);
        PRINT_DEBUG("IP packet, total length [%u], payload length [%u], payload offset [%u], src ipaddr [%s], dest "
                    "ipaddr [%s], payload protocol [%u]",
                    ip_size, tcp_size, tcp_offset, pkt_info.src_ipaddr, pkt_info.dst_ipaddr, pkt_info.ip_protocol);
    } else {
        PRINT_ERROR("Only IPv4/IPv6 packets are supported [%u]!", pkt_info.ip_version);
        return;
    }

    if (pkt_info.ip_protocol == IPPROTO_TCP) {
        if (tcp_size < sizeof(struct ndpi_tcphdr)) {
            PRINT_ERROR("Too short packet [%u][%u] for next TCP header", tcp_size, sizeof(struct ndpi_tcphdr));
            return;
        }
        tcph = (struct ndpi_tcphdr *)((u_int8_t *)iph + tcp_offset);
        pkt_info.src_port = ntohs(tcph->source);
        pkt_info.dst_port = ntohs(tcph->dest);

        PRINT_DEBUG("TCP packet, src port [%u], dest port [%u]", pkt_info.src_port, pkt_info.dst_port);
    } else if (pkt_info.ip_protocol == IPPROTO_UDP) {
        if (tcp_size < sizeof(struct ndpi_udphdr)) {
            PRINT_ERROR("Too short packet [%u][%u] for next UDP header", tcp_size, sizeof(struct ndpi_udphdr));
            return;
        }
        udph = (struct ndpi_udphdr *)((u_int8_t *)iph + tcp_offset);
        pkt_info.src_port = ntohs(udph->source);
        pkt_info.dst_port = ntohs(udph->dest);

        PRINT_DEBUG("UDP packet, src port [%u], dest port [%u]", pkt_info.src_port, pkt_info.dst_port);
    } else {
        PRINT_ERROR("Only TCP/UDP packets are supported [%u]!", pkt_info.ip_protocol);
        return;
    }

    packet_processing(workflow, iph, ip_size, time_ms, &pkt_info);
}

static void print_usage(const char *exe_name) {
    fprintf(stderr, "Device Classify tools.\n");
    fprintf(stderr, "Usage: %s [options] ...\n", exe_name);
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "    -h,--help                         Show this help message.\n");
    fprintf(stderr, "    -d <NUMBER>,--debug=<NUMBER>      Debug level. default is [%u].\n", LOG_LEVEL);
    fprintf(stderr, "    -i <STRING>,--ifname=<STRING>     Capture packet from iface name. default is [auto]\n");
    fprintf(stderr, "    -o <STRING>,--output=<STRING>     Output file, default is [%s].\n", "stdio");
    fprintf(stderr, "    -F,--flush                        Flush output file, default is [%d].\n", false);
    fprintf(stderr, "    -f <STRING>,--filter=<STRING>     Packet filter, default is [%s].\n", PCAP_FILTER);
    fprintf(stderr, "    -t <NUMBER>,--timeout=<NUMBER>    Packet flow timeout, default is [%u] seconds.\n",
            (WORKFLOW_TIMEOUT / TICK_RESOLUTION));
}

static void main_exit(int signo) {
    // Cleanup
    ndpi_flow_info_free(&G_WORKFLOW);

    if (G_WORKFLOW.ndpi_struct != NULL) {
        ndpi_exit_detection_module(G_WORKFLOW.ndpi_struct);
    }

    if (G_WORKFLOW.pcap_handle != NULL) {
        pcap_close(G_WORKFLOW.pcap_handle);
    }

    if (G_WORKFLOW.dump_file != NULL) {
        free(G_WORKFLOW.dump_file);
    }

    if (signo) {
        PRINT_ERROR("Exit by signal [%d]", signo);
    }
    exit(signo);
}

int main(int argc, char *argv[]) {
    int ret = 0;
    int32_t opt = 0;
    int32_t opt_index = 0;
    bool help = false;

    char *ifname = NULL;
    pcap_if_t *devices = NULL;
    char *filter = PCAP_FILTER;
    struct bpf_program bpf = {0};
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    NDPI_PROTOCOL_BITMASK bitmask = {0};
    uint32_t ipaddr = 0, netmask = 0;

    signal(SIGINT, main_exit);
    signal(SIGTERM, main_exit);
    signal(SIGQUIT, main_exit);
    signal(SIGUSR1, device_entry_dump);

    G_WORKFLOW.flow_timeout = WORKFLOW_TIMEOUT;
    G_WORKFLOW.device_timeout = DEVICE_TIMEOUT;

    static struct option long_options[] = {
        {"help", no_argument, 0, 'h'},          {"debug", required_argument, 0, 'd'},
        {"ifname", required_argument, 0, 'i'},  {"output", required_argument, 0, 'o'},
        {"flush", required_argument, 0, 'F'},   {"filter", required_argument, 0, 'f'},
        {"timeout", required_argument, 0, 't'}, {0, 0, 0, 0}};

    while ((opt = getopt_long(argc, argv, "i:o:Ff:t:d:h", long_options, &opt_index)) != -1) {
        switch (opt) {
            case 0:
                if (strcmp("ifname", long_options[opt_index].name) == 0) {
                    ifname = optarg;
                }
                if (strcmp("output", long_options[opt_index].name) == 0) {
                    if (G_WORKFLOW.dump_file != NULL) {
                        free(G_WORKFLOW.dump_file);
                    }
                    G_WORKFLOW.dump_file = strdup(optarg);
                }
                if (strcmp("flush", long_options[opt_index].name) == 0) {
                    G_WORKFLOW.dump_flush = true;
                }
                if (strcmp("filter", long_options[opt_index].name) == 0) {
                    filter = optarg;
                }
                if (strcmp("timeout", long_options[opt_index].name) == 0) {
                    G_WORKFLOW.flow_timeout = strtoul(optarg, NULL, 10) * TICK_RESOLUTION;
                }
                if (strcmp("debug", long_options[opt_index].name) == 0) {
                    LOG_LEVEL = strtoul(optarg, NULL, 10);
                }
                break;
            case 'i':
                ifname = optarg;
                break;
            case 'o':
                if (G_WORKFLOW.dump_file != NULL) {
                    free(G_WORKFLOW.dump_file);
                }
                G_WORKFLOW.dump_file = strdup(optarg);
                break;
            case 'F':
                G_WORKFLOW.dump_flush = true;
                break;
            case 'f':
                filter = optarg;
                break;
            case 't':
                G_WORKFLOW.flow_timeout = strtoul(optarg, NULL, 10) * TICK_RESOLUTION;
                break;
            case 'd':
                LOG_LEVEL = strtoul(optarg, NULL, 10);
                break;
            case 'h':
                help = true;
                goto err;
            default:
                PRINT_ERROR("Unknown option -- %c\n\n", opt);
                help = true;
                goto err;
        }
    }

    PRINT_DEBUG("Ifname: [%s]", (ifname == NULL) ? "(auto)" : ifname);
    PRINT_DEBUG("Output: [%s]", (G_WORKFLOW.dump_file == NULL) ? "(stdout)" : G_WORKFLOW.dump_file);
    PRINT_DEBUG("Filter: [%s]", (filter == NULL) ? "(all)" : filter);
    PRINT_DEBUG("Flush: [%s]", (G_WORKFLOW.dump_flush) ? "true" : "false");
    PRINT_DEBUG("Flow Timeout: [%u]", G_WORKFLOW.flow_timeout);
    PRINT_DEBUG("Device Timeout: [%u]", G_WORKFLOW.device_timeout);

    if (ifname == NULL) {
        if (pcap_findalldevs(&devices, errbuf)) {
            PRINT_ERROR("Couldn't find default device: %s", errbuf);
            return 1;
        }
        ifname = devices[0].name;
    }

    // Get network device source IP address and netmask.
    if (pcap_lookupnet(ifname, &ipaddr, &netmask, errbuf) == PCAP_ERROR) {
        PRINT_ERROR("pcap lookupnet error [%s]!", errbuf);
        return 1;
    }

    PRINT_INFO("Capturing on device: [%s], addr[0x%08x][0x%08x]", ifname, ipaddr, netmask);

    G_WORKFLOW.pcap_handle = pcap_open_live(ifname, PCAP_SNAP_LEN, PCAP_PROMISC, PCAP_READ_TIMEOUT, errbuf);
    if (G_WORKFLOW.pcap_handle == NULL) {
        PRINT_ERROR("Couldn't open device [%s]: [%s]", ifname, errbuf);
        return 1;
    }

    // Convert the packet filter epxression into a packet filter binary.
    if (pcap_compile(G_WORKFLOW.pcap_handle, &bpf, filter, 1, netmask) == PCAP_ERROR) {
        PRINT_ERROR("pcap compile error [%s][%s]!", filter, pcap_geterr(G_WORKFLOW.pcap_handle));
        return 1;
    }

    // Bind the packet filter to the libpcap handle.
    if (pcap_setfilter(G_WORKFLOW.pcap_handle, &bpf) == PCAP_ERROR) {
        PRINT_ERROR("pcap set filter error [%s][%s]!", filter, pcap_geterr(G_WORKFLOW.pcap_handle));
        return 1;
    }

    // Initialize nDPI
    G_WORKFLOW.ndpi_struct = ndpi_init_detection_module(NULL);
    if (G_WORKFLOW.ndpi_struct == NULL) {
        PRINT_ERROR("Failed to initialize nDPI!");
        return 1;
    }
#if 0
    NDPI_BITMASK_SET_ALL(bitmask);
#else
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_DHCP);
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_DNS);
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_TLS);
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_HTTP);
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_MDNS);
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_NETBIOS);
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_SMBV1);
    NDPI_ADD_PROTOCOL_TO_BITMASK(bitmask, NDPI_PROTOCOL_LLMNR);
#endif
    ndpi_set_protocol_detection_bitmask2(G_WORKFLOW.ndpi_struct, &bitmask);
    ndpi_finalize_initialization(G_WORKFLOW.ndpi_struct);

    // Start packet capture loop
    ret = pcap_loop(G_WORKFLOW.pcap_handle, 0, packet_handler, &G_WORKFLOW);

err:
    if (help) {
        print_usage(argv[0]);
    }
    main_exit(ret);
}
