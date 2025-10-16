#include	<stdio.h>
#include	<stdlib.h>
#include	<stdint.h>
#include	<unistd.h>
#include	<sys/types.h>
#include	<sys/stat.h>
#include	<netinet/in.h>
#include	<netdb.h>
#include	<sys/select.h>
#include	<sys/socket.h>
#include	<arpa/inet.h>
#include	<string.h>
#include	<errno.h>
#include	<sys/time.h>
#include	<sys/types.h>
#include	<pthread.h>
#include	<stdarg.h>
#include	<termio.h>
#include	<stdlib.h>
#include	<sys/stat.h>
#include	<sys/wait.h>
#include	<fcntl.h>
#include	<signal.h>
#include	<time.h>
#include	<linux/rtc.h>
#include	<sys/ioctl.h>
#include	<math.h>
#include	<getopt.h>
#include	<linux/types.h>
#include	<linux/spi/spidev.h>
#include	<dirent.h>

#include	"KISA_SEED_CBC.h"
#include	"KISA_SHA256.h"

#include	"jslee.h"
#include	"structs.h"

#if 0
static timer_t spi_timerID;

int      spi_fd;
int      ret = 0;
uint8_t  bits = 16;
unsigned int mode = SPI_MODE_1;
unsigned int lsb_first = 0;
uint32_t speed = 1000000;
uint16_t tx[1];
uint16_t rx[1] = {0x00,};
uint16_t adc_cmd, adc_result;

struct spi_ioc_transfer tr;

static void spi_process(void)
{
   int   i, j;

   for(i = 0;  i < MAX_ADC_CH+2;  i++)
   {
      if(i < MAX_ADC_CH)
      {
         tx[0] = Get_Cmd(i);
         //tx[0] = (uint8_t)((adc_cmd >> 8) & 0xFF);
         //tx[1] = (uint8_t) (adc_cmd & 0xFF);
      }
      else
      {
         tx[0] = 0;
         //tx[1] = 0;
      }
      ret = ioctl(spi_fd, SPI_IOC_MESSAGE(1), &tr);

      if(i > 1)
      {
         adc_result = rx[0];//(uint16_t)(rx[0] << 8) + rx[1];
         RealADC_Value[i-2][ADC_Index] = (adc_result & 0x0FFF);
      }
   }
  	
   if(++ADC_Index >= MAX_ADC_COUNT) ADC_Index = 0;
}

void Init_spi(void)
{
   tr.tx_buf = (unsigned long)&tx;
   tr.rx_buf = (unsigned long)&rx;
   tr.len = 1;
   tr.delay_usecs = 2;
   tr.speed_hz = speed;
   tr.bits_per_word = bits;
   tr.cs_change = 0;

	spi_fd = open("/dev/spidev1.0", O_RDWR);
	if (spi_fd < 0)
	{
		printf("can't open device");
		return;
	}

	// Set mode
	if ((ret = ioctl(spi_fd, SPI_IOC_WR_MODE, &mode)) < 0) {
		fprintf(stderr, "%s\r\n", strerror(errno));
		exit(EXIT_FAILURE);
	}

	if ((ret = ioctl(spi_fd, SPI_IOC_RD_MODE, &mode)) < 0) {
		fprintf(stderr, "%s\r\n", strerror(errno));
		exit(EXIT_FAILURE);
	}

	ret = ioctl(spi_fd, SPI_IOC_WR_BITS_PER_WORD, &bits);
	if (ret == -1)
	{
		printf("can't set bits per word");
		return;
	}
	ret = ioctl(spi_fd, SPI_IOC_RD_BITS_PER_WORD, &bits);
	if (ret == -1)
	{
		printf("can't get bits per word");
		return;
	}

	// Set word order
	if ((ret = ioctl(spi_fd, SPI_IOC_WR_LSB_FIRST , &lsb_first)) < 0) {
		fprintf(stderr, "%s\r\n", strerror(errno));
		exit(EXIT_FAILURE);
	}

	if ((ret = ioctl(spi_fd, SPI_IOC_RD_LSB_FIRST, &lsb_first)) < 0) {
		fprintf(stderr, "%s\r\n", strerror(errno));
		exit(EXIT_FAILURE);
	}
		

	ret = ioctl(spi_fd, SPI_IOC_WR_MAX_SPEED_HZ, &speed);
	if (ret == -1)
	{
		printf("can't set max speed hz");
		return;
	}
	ret = ioctl(spi_fd, SPI_IOC_RD_MAX_SPEED_HZ, &speed);
	if (ret == -1)
	{
		printf("can't get max speed hz");
		return;
	}

   createTimer(&spi_timerID, 0, 20, spi_process);
   printf("start SPI Timer\n");
}

#else

#if 0
static uint16_t	spi_result[16] = {0};
void *spi_process(void *argument)
{
   time_t	ticks_spi;
   FILE	*fp = NULL;
   int i, j;
   char buffer[10];
   int value[16];
   uint16_t ch = 0;
   uint16_t adc_cmd;
   uint16_t adc_result;

   int spi_fd, ret = 0;
   uint8_t bits = 8;
   uint32_t speed = 500000;
   uint8_t tx[2];
   uint8_t rx[2] = {0x00, 0x00};

   struct spi_ioc_transfer tr = {
      .tx_buf = (unsigned long)&tx,
      .rx_buf = (unsigned long)&rx,
      .len = 2,
      .delay_usecs = 0,
      .speed_hz = speed,
      .bits_per_word = bits,
      .cs_change = 0,
   };

   spi_fd = open("/dev/spidev1.0", O_RDWR);
   if (spi_fd < 0)
   {
      printf("can't open device");
      return;
   }

   ret = ioctl(spi_fd, SPI_IOC_WR_BITS_PER_WORD, &bits);
   if (ret == -1)
   {
      printf("can't set bits per word");
      return;
   }
   ret = ioctl(spi_fd, SPI_IOC_RD_BITS_PER_WORD, &bits);
   if (ret == -1)
   {
      printf("can't get bits per word");
      return;
   }

   ret = ioctl(spi_fd, SPI_IOC_WR_MAX_SPEED_HZ, &speed);
   if (ret == -1)
   {
      printf("can't set max speed hz");
      return;
   }
   ret = ioctl(spi_fd, SPI_IOC_RD_MAX_SPEED_HZ, &speed);
   if (ret == -1)
   {
      printf("can't get max speed hz");
      return;
   }

   while(1)
   {
      for(i = 0;  i < MAX_ADC_CH;  i++)
      {
         adc_cmd = Get_Cmd(i);
         tx[0] = (uint8_t)((adc_cmd >> 8) & 0xFF);
         tx[1] = (uint8_t) (adc_cmd & 0xFF);
         ret = ioctl(spi_fd, SPI_IOC_MESSAGE(1), &tr);
         for(j = 0;  j < 100;  j++);
         ret = ioctl(spi_fd, SPI_IOC_MESSAGE(1), &tr);
         for(j = 0;  j < 100;  j++);
         tx[0] = 0x00;
         tx[1] = 0x00;
         ret = ioctl(spi_fd, SPI_IOC_MESSAGE(1), &tr);

         adc_result = (uint16_t)(rx[0] << 8) + rx[1];
         spi_result[i] = (adc_result & 0x0FFF);
         RealADC_Value[i][ADC_Index] = (adc_result & 0x0FFF);
      }

      if(++ADC_Index >= MAX_ADC_COUNT) ADC_Index = 0;
      usleep(20000);
   }

   printf("SPI:Exit...(%.24s)\n", ctime(&ticks_spi));
   return;
}

#else

#define  SPI_FIFO     "/tmp/spi_fifo"

static timer_t spi_timerID;
static int     spi_fifo_wfd = NULL;

int      spi_fd;
int      ret = 0;
uint8_t  bits = 8;
unsigned int mode = SPI_MODE_0;
unsigned int lsb_first = 0;
uint32_t speed = 1000000;
uint8_t  tx[2];
uint8_t  rx[2] = {0x00, 0x00};
uint16_t adc_cmd, adc_result;

struct spi_ioc_transfer tr;

int         sts;
pthread_t   thread_id;

void spi_process(void)
{
   #if 1
   char  cmd = 0x77;

   if (write(spi_fifo_wfd, (char *)&cmd, 1) < 0) // to wait time event
      printf("Writing data to spi_fifo is failed!:%d\n", errno);

   #else
   int i, j;

   for(i = 0;  i < MAX_ADC_CH+2;  i++)
   {
      if(i < MAX_ADC_CH)
      {
         //if(i < 2)   adc_cmd = Get_Cmd(0);
         //else        adc_cmd = Get_Cmd(i);
         adc_cmd = Get_Cmd(i);
         tx[0] = (uint8_t)((adc_cmd >> 8) & 0xFF);
         tx[1] = (uint8_t) (adc_cmd & 0xFF);
      }
      else
      {
         adc_cmd = Get_Cmd(0);
         tx[0] = (uint8_t)((adc_cmd >> 8) & 0xFF);
         tx[1] = (uint8_t) (adc_cmd & 0xFF);
      }
      ret = ioctl(spi_fd, SPI_IOC_MESSAGE(1), &tr);

      if(i > 1)
      {
         adc_result = (uint16_t)(rx[0] << 8) + rx[1];
         RealADC_Value[i-2][ADC_Index] = (adc_result & 0x0FFF);
      }
   }

   if(++ADC_Index >= MAX_ADC_COUNT) ADC_Index = 0;
   #endif
}

void *spi_thread(void *argument)
{
   int   spi_id;
   int   i, j, recv_cmd;

   /* fifo open */
   if ((spi_id = open(SPI_FIFO, O_RDONLY)) < 0)
   {
      printf("SPI recive fifo for write open error:%d\n", errno);
      exit(1);
   }

	while (1)
	{
      ret = read(spi_id, &recv_cmd, 1);
      if(ret <= 0) 
         continue;

      for(i = 0;  i < MAX_ADC_CH+2;  i++)
      {
         if(i < MAX_ADC_CH)
         {
            //if(i < 2)   adc_cmd = Get_Cmd(0);
            //else        adc_cmd = Get_Cmd(i);
            adc_cmd = Get_Cmd(i);
            tx[0] = (uint8_t)((adc_cmd >> 8) & 0xFF);
            tx[1] = (uint8_t) (adc_cmd & 0xFF);
         }
         else
         {
            adc_cmd = Get_Cmd(0);
            tx[0] = (uint8_t)((adc_cmd >> 8) & 0xFF);
            tx[1] = (uint8_t) (adc_cmd & 0xFF);
         }
         ret = ioctl(spi_fd, SPI_IOC_MESSAGE(1), &tr);

         if(i > 1)
         {
            adc_result = (uint16_t)(rx[0] << 8) + rx[1];
            RealADC_Value[i-2][ADC_Index] = (adc_result & 0x0FFF);
         }
      }

      if(++ADC_Index >= MAX_ADC_COUNT) ADC_Index = 0;
   }
}

void Init_spi(void)
{
   tr.tx_buf = (unsigned long)&tx;
   tr.rx_buf = (unsigned long)&rx;
   tr.len = 2;
   tr.delay_usecs = 1;
   tr.speed_hz = speed;
   tr.bits_per_word = bits;
   tr.cs_change = 0;

   spi_fd = open("/dev/spidev1.0", O_RDWR);
   if (spi_fd < 0)
   {
      printf("can't open device");
      return;
   }

   // Set mode
   if ((ret = ioctl(spi_fd, SPI_IOC_WR_MODE, &mode)) < 0) {
      fprintf(stderr, "%s\r\n", strerror(errno));
      exit(EXIT_FAILURE);
   }

   if ((ret = ioctl(spi_fd, SPI_IOC_RD_MODE, &mode)) < 0) {
      fprintf(stderr, "%s\r\n", strerror(errno));
      exit(EXIT_FAILURE);
   }

   ret = ioctl(spi_fd, SPI_IOC_WR_BITS_PER_WORD, &bits);
   if (ret == -1)
   {
      printf("can't set bits per word");
      return;
   }
   ret = ioctl(spi_fd, SPI_IOC_RD_BITS_PER_WORD, &bits);
   if (ret == -1)
   {
      printf("can't get bits per word");
      return;
   }

   // Set word order
   if ((ret = ioctl(spi_fd, SPI_IOC_WR_LSB_FIRST , &lsb_first)) < 0) {
      fprintf(stderr, "%s\r\n", strerror(errno));
      exit(EXIT_FAILURE);
   }

   if ((ret = ioctl(spi_fd, SPI_IOC_RD_LSB_FIRST, &lsb_first)) < 0) {
      fprintf(stderr, "%s\r\n", strerror(errno));
      exit(EXIT_FAILURE);
   }
		

   ret = ioctl(spi_fd, SPI_IOC_WR_MAX_SPEED_HZ, &speed);
   if (ret == -1)
   {
      printf("can't set max speed hz");
      return;
   }
   ret = ioctl(spi_fd, SPI_IOC_RD_MAX_SPEED_HZ, &speed);
   if (ret == -1)
   {
      printf("can't get max speed hz");
      return;
   }

   if ((mknod(SPI_FIFO, S_IFIFO | 0666, 1) < 0) && (errno != EEXIST))
   {
      printf("SPI FIFO create error:%d\n", errno);
      exit(1);
   }

   pthread_create(&thread_id, NULL, spi_thread, NULL);

   if((spi_fifo_wfd = open(SPI_FIFO, O_WRONLY)) < 0)
   {
      printf("RS485 fifo for writing open error:%d\n", errno);
      exit(1);
   }

   createTimer(&spi_timerID, 0, 50, spi_process);
   printf("start SPI Timer\n");

   //pthread_join(thread_id, (void**)&sts);
}
#endif
#endif
