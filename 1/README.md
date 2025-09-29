# device_classify
> A device classify tools power by nDPI

## Usage

```bash
# device_classify -h
Device Classify tools.
Usage: device_classify [options] ...
Options:
    -h,--help                         Show this help message.
    -d <NUMBER>,--debug=<NUMBER>      Debug level. default is [1].
    -i <STRING>,--ifname=<STRING>     Capture packet from iface name. default is [auto]
    -o <STRING>,--output=<STRING>     Output file, default is [stdio].
    -F,--flush                        Flush output file, default is [0].
    -f <STRING>,--filter=<STRING>     Packet filter, default is [tcp or udp].
    -t <NUMBER>,--timeout=<NUMBER>    Packet flow timeout, default is [60] seconds.
```

## Example
```bash
$ ./device_classify -d 2 -i br-lan -f "(tcp or udp) and inbound" -t 30 -o /tmp/device_classify.out -F
```

## Output

|#|Macaddr|IPaddr|IP6addr|Name|Type|TypeConfidence|OS|OSConfidence|
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
|0|08:3A:8D:47:4F:98|192.168.2.211||espressif|Wear|90|Unknown|0|
|1|AC:5A:FC:CF:DD:B1|192.168.2.217|fe80::d621:d243:e0b8:7672|????|PC|90|Windows|90|
|2|AC:5A:FC:CF:DD:6B|192.168.2.147|fe80::d705:a769:c459:36c8|chen_work|PC|100|Windows|100|
|3|8A:11:F2:97:48:D4|192.168.2.234||iqoo-12|Phone|100|Android|100|
|4|2C:B0:FD:A7:FD:5D|192.168.2.184|fe80::e4ff:e679:1ae3:5eeb|chen_work|Phone|90|Android|90|
|5|AC:5A:FC:CF:E2:4D|192.168.2.212|fe80::bdf3:c24a:c175:cbfe|chen_work|PC|100|Windows|100|
|6|82:48:5F:07:AF:87|192.168.2.226||chen_work|Unknown|0|Unknown|0|
|7|A6:50:EF:68:03:9C|192.168.2.166||iqoo-12|Phone|90|Android|90|
|8|7C:8A:E1:52:9C:F6|192.168.2.103|fe80::ffc0:6969:8ae1:7c91|chen_work|PC|100|Windows|100|
|9|9A:63:0C:86:98:CD|192.168.2.164|fe80::181a:9170:6d7:dc3f|chen_work|Phone|60|iOS|90|
|10|AA:12:37:AD:E2:21|192.168.2.155||oneplus-13|Phone|100|Android|100|
|11|08:71:90:36:0D:F8|192.168.2.190||????|PC|60|Windows|60|
|12|AC:5A:FC:CF:E2:52|192.168.2.218|fe80::2f6b:d218:efab:13b0|chen_work|PC|100|Windows|100|
|13|AC:5A:FC:CF:E2:02|192.168.2.137||laptop-pi5sm9t4|PC|100|Windows|100|

![output](output.png)

### Type
* Unknown
* PC
* Phone
* Pad
* TV
* Network
* IOT
* Wear

### OS
* Unknown
* Windows
* MacOS
* Linux
* Android
* iOS

### Confidence
0 ~ 100
