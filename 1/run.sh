#!/bin/sh
TOP=$(pwd)
TARGET=${TOP}/device_classify
LIBNDPI=${TOP}/libndpi
IFNAME=eno8403

rm -f ${TARGET}.log ${TARGET}.out
sudo ${TARGET} -i ${IFNAME} -o ${TARGET}.out -F -d 2 2>${TARGET}.log
