file(READ ${IN} hex HEX)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," hex "${hex}")
file(WRITE ${OUT}
"static const unsigned char g_DriverBlob[] = {${hex}};\nstatic const unsigned long g_DriverBlobSize = sizeof(g_DriverBlob);\n")
