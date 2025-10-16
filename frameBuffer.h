#ifndef FRAMEBUFFER_FRAMEBUFFER_H
#define FRAMEBUFFER_FRAMEBUFFER_H

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <linux/fb.h>

#define FONT_WIDTH 2
#define FONT_HEIGHT 24
#define FONT_AMOUNT 96
#define FONT_SIZE FONT_WIDTH * FONT_HEIGHT

extern unsigned char asciiFontTbl[FONT_WIDTH * FONT_HEIGHT * FONT_AMOUNT];
extern unsigned char stringSizeTbl[];
extern unsigned char stringFontTbl[];
extern unsigned char background_16[];

extern void ClearFrameBuffer(int posx, int posy, int sizex, int sizey, int fillcolor);
extern void ClearAllFrameBuffer(int);
extern int openFrameBufferDiver(void);
extern void setColor(int back, int line, int font);
extern void writeASCStringInFrameBuffer(int startX, int startY, unsigned char *str);
extern void writeOneFontInFrameBuffer(int startX, int startY, char ch);
extern void writeStringInFrameBuffer(int startX, int startY, int idx);
#endif //FRAMEBUFFER_FRAMEBUFFER_H
