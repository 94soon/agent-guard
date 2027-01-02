#!/bin/sh
# Sessions that began before version 4 start this file.
exec sh "${0%/*}/run" "$1" "$2"
