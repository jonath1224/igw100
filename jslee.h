#define  SERVER_FIFO "/tmp/server_fifo"   /* server recive command -> client send command */

#define BUFSIZE         500
#define MAX_CH          256
#define MAX_ADC_CH      16
#define MAX_SUB_CH      16
#define MAX_FACILITY    16
#define MAX_ADC_COUNT   100
#define MAX_SS          16
#define MAX_CHIM        8

#define MAXARRAY        5

#define PARSESIZE       50    // Max Parse Item
#define MAXPARSEMSG     25    // Max Parse String = 25 chars

#define TIMEGAP         0     // 32400
typedef struct {
   uint8_t  Count;
   char     Header[PARSESIZE][MAXPARSEMSG];
   char     Value [PARSESIZE][MAXPARSEMSG];
} ParseMsg;

typedef struct {
   uint8_t  Count;
   uint16_t Value[MAXARRAY];
} ParseValue;

typedef enum {
   NULL_TYPE = 0,
   PT100_TYPE,
   PH_TYPE,
   CURRENT_TYPE,
   PRESSURE_TYPE,
   CHECK_TYPE,

   MAX_ADC_TYPE
} ADC_TYPE;

typedef enum {
   LORA_RCV_TYPE = 1,
   LORA_POLL_TYPE,
   WATT_METER_TYPE,

   MAX_UART_TYPE
} UART_TYPE;


typedef enum {
   STATUS_ID = 0,
   DATETIME_ID,
   VALUE1_ID,
   VALUE2_ID,
   VALUE3_ID,
   VALUE4_ID,
   VALUE5_ID,
   VALUE6_ID,
   VALUE7_ID,
   VALUE8_ID,
   VALUE9_ID,
   VALUE10_ID,
   VALUE11_ID,
   VALUE12_ID,
   VALUE13_ID,
   VALUE14_ID,
   VALUE15_ID,
   VALUE16_ID,

   ADC1_ID,
   ADC2_ID,
   ADC3_ID,
   ADC4_ID,
   ADC5_ID,
   ADC6_ID,
   ADC7_ID,
   ADC8_ID,
   ADC9_ID,
   ADC10_ID,
   ADC11_ID,
   ADC12_ID,
   ADC13_ID,
   ADC14_ID,
   ADC15_ID,
   ADC16_ID,

   TYPE1_ID,
   TYPE2_ID,
   TYPE3_ID,
   TYPE4_ID,
   TYPE5_ID,
   TYPE6_ID,
   TYPE7_ID,
   TYPE8_ID,
   TYPE9_ID,
   TYPE10_ID,
   TYPE11_ID,
   TYPE12_ID,
   TYPE13_ID,
   TYPE14_ID,
   TYPE15_ID,
   TYPE16_ID,

   LOGINID_ID,
   LOGINPWD_ID,
   PASSWORD_ID,

   GWCODE_ID,
   GWVER_ID,

   DHCP_ID,
   GATEWAY_ID,
   IPADDR_ID,
   NETMASK_ID,

   SERVERIP_ID,
   SERVERPORT_ID,

   COMCODE_ID,
   SMOKESTACK_ID,

   UART1_ID,
   UART2_ID,
   UART3_ID,
   UART4_ID,
   UART5_ID,
   UART6_ID,
   UART7_ID,
   UART8_ID,
   UART9_ID,
   UART10_ID,

   CENTURY_ID,
   YEAR_ID,
   MONTH_ID,
   DATE_ID,
   HOUR_ID,
   MINUTE_ID,
   SECOND_ID,

   CMD_ID,		// 79
   TYPE_ID,		// 80

   A_CH_ID,		// 81
   A_TYPE_ID,	// 82
   A_STS_ID,	// 83
   A_MIN_ID,	// 84
   A_REF_ID,	// 85
   A_MAX_ID,	// 86
   A_FACI_ID,	// 87
   A_OPT_ID,	// 88

   RELA_ID,		// 89
   A_FACIN_ID, // 90
   S_BOARD_ID, // 91
   MAC_ID,     // 92
   CC0_ID,     // 93
   SC0_ID,     // 94
   SC1_ID,     // 95
   SC2_ID,     // 96
   SC3_ID,     // 97
   SC4_ID,     // 98
   SC5_ID,     // 99
   SC6_ID,     // 100
   SC7_ID,     // 101

   SSU1_ID,    // 102
   SSU2_ID,    // 103
   SSU3_ID,    // 104
   SSU4_ID,    // 105
   SSU5_ID,    // 106
   SSU6_ID,    // 107
   SSU7_ID,    // 108
   SSU8_ID,    // 109

   SSC1_ID,    // 110
   SSC2_ID,    // 111
   SSC3_ID,    // 112
   SSC4_ID,    // 113
   SSC5_ID,    // 114
   SSC6_ID,    // 115
   SSC7_ID,    // 116
   SSC8_ID,    // 117

   GW_TYPE_ID, // 118

   MAX_ID
} Header_Msg_ID;


typedef enum {
   ESP_NULL = 0,
   ESP_GW_ID,
   ESP_NW_ID,
   ESP_SVR_ID,
   ESP_COMP_ID,
   ESP_DT_ID,
   ESP_A_VAL_ID,
   ESP_UART_ID,
   ESP_A_TYPE_ID,
   ESP_A_FACI_ID,
   ESP_A_STS,
   ESP_A_CHIMNEY,
   ESP_ADC0,
   ESP_ADC1,
   ESP_ADC2,
   ESP_ADC3,
   ESP_ADC4,
   ESP_ADC5,
   ESP_ADC6,
   ESP_ADC7,
   ESP_ADC8,
   ESP_ADC9,
   ESP_ADC10,
   ESP_ADC11,
   ESP_ADC12,
   ESP_ADC13,
   ESP_ADC14,
   ESP_ADC15,

   ESP_RELA,
   ESP_PASSWD,

   MAX_ESP_REQ
} ESP_Msg_ID;

extern uint32_t Timer1_Flag;
extern uint32_t Timer1Sec;

extern uint8_t  ADC_Index;
extern uint16_t RealADC_Value[MAX_ADC_CH][MAX_ADC_COUNT];
extern int      ADC_Value[MAX_CH];

extern uint8_t  LoginFlag;
extern uint8_t  LoginOKFlag;

extern uint8_t  ComType;
extern uint8_t  PwdFlag;
extern uint8_t  TypeID;
extern uint8_t  SubBDID;
extern int      ChInfo;

extern ParseValue  RxParseVal;

#if 1  // RX Data Parsing Test
extern char     TestBuf[BUFSIZE];
#endif

extern char     RecvBuf[BUFSIZE];
extern int      RxFlag1;
extern int      RxState1;
extern int      RxBuff1Cnt;
extern char     RxBuff1[BUFSIZE];
extern int      TxBuff1Cnt;
extern char     TxBuff1[BUFSIZE];

extern int      TxBuff2Cnt;
extern char     TxBuff2[512];

extern int      RxFlag4;
extern int      RxState4;
extern int      TxBuff4Cnt;
extern char     TxBuff4[100];

extern int      RxFlag6;
extern int      RxState6;
extern int      TxBuff6Cnt;
extern char     TxBuff6[100];

extern ParseMsg RxParseBuff;
extern ParseMsg TxParseBuff;

extern int      LCDIndex;
extern int      LCDFlag;
extern int      CurTemp;
extern int      CurPress;
extern int      CurpH;
extern int      CurCur1;
extern int      CurCur2;
extern int      CurCur3;
extern int      CurCur4;
extern int      CurCIdx;

extern uint8_t  TestMode;

extern int      BlankCnt;

//-----------------------------------------------------------------------------------------
// Set by ESP-32
typedef struct {
   char  Type[10];
   char  Status[10];
   char  Facility[10];
   char  PFacility[10];
   char  Option[10];
   int   Min;
   int   Ref;
   int   Max;
   int   OptValue;
} __attribute__ ((packed)) ADC_Info;

typedef struct {
   char  Type[10];
   char  Status[10];
   char  Facility[10];
   char  PFacility[MAX_SS][10];
   char  Option[10];
   int   Chimney;
   int   Min;
   int   Ref;
   int   Max;
   int   OptValue;
} __attribute__ ((packed)) ADC_InfoN;

// JONATHAN_20231028
typedef struct {
   uint8_t  CType;					// 측정항목 (0:사용안함, 1:온도, 2:차압, 3:pH, 4:전류[대표], 5:기타)
   uint8_t  CStatus;				// 채널상태 (8:점검중, 0:정상, 1:비정상범위)
   uint8_t  COperation;			// 가동상태 (0:미가동, 1:가동)
   uint8_t  CKind;					// 시설종류 (0:배출시설, 1:방지시설, 2:송풍시설)
} __attribute__ ((packed)) CHANNELInfo;							// ADC채널정보

typedef struct {
   uint8_t  State;					// 자료상태 (8:점검중, 4:전원단절, 2:통신불량, 1:비정상범위, 0:정상)
   uint8_t  Operation;			// 가동상태 (0:미가동, 1:가동)
   uint8_t  PStatus;				// 방지시설정상여부 (0:비정상, 9:배출시설가동유예, 8:방지시설중지유예, 1:정상, 3:해당없음) ==> 유예시간 미적용
   char     FacCode[6];			// 배출시설 (채널설정시)
   char     PFacCode[6];		// 방지/송풍시설 (채널설정시) 
   int      Value;            // 측정값
} __attribute__ ((packed)) STATUSData;								// 자료상태

typedef struct {
   //char        DateTime[14];	// 수집날짜시간 (YYYYMMDDHHMMSS)
   STATUSData  Status[MAX_CH];// 상기자료상태
} REPORTData;									// 보고자료

typedef struct {
   uint8_t     Trans[4];      // 0 : 'b', 1 : 'c', 2 : 'e', 3 : 'f'
   ADC_Info    Info;          // 정보
   STATUSData  Status;        // 상기자료상태
} TRANSData;                  // 교대운전 자료

typedef struct {
   char     Type;
   char     Domain[40];
   char     Port[5];
   char     Path[50];
   char     ID[10];
   char     PWD[10];
   char     SVRIP[15];
} FTPData;

typedef struct {
   REPORTData  Rep5Sec[60];
   REPORTData  Rep5Min[6];
   REPORTData  Rep30Min;

   CHANNELInfo CHInfo[MAX_CH];

   uint8_t     BSStatus[MAX_CH];
   uint8_t     SStatus[MAX_CH];
   uint8_t     OPStatus[MAX_CH];

   uint16_t    Eoffon[MAX_CH];   // 배출시설 가동시작 시점
   uint16_t    Ponoff[MAX_CH];   // 방지시설 가동중지 시점
   uint8_t     ErunPrvs[MAX_CH]; // 배출시설 이전가동상태
   uint8_t     ErunCurr[MAX_CH]; // 배출시설 현재가동상태
   uint8_t     PrunPrvs[MAX_CH]; // 방지시설 이전가동상태
   uint8_t     PrunCurr[MAX_CH]; // 방지시설 현재가동상태
} __attribute__ ((packed)) ChimneyData;

extern ChimneyData ChimData[MAX_SS];

extern REPORTData  Rep5Sec[60];			   // 보고자료(5초)
extern REPORTData  Rep5Min[6];				// 보고자료(5분)
extern REPORTData  Rep30Min;					// 보고자료(30분)

extern TRANSData   E5Min[MAX_SS][6];      // 배출장치 교대 운전 5분 자료
extern TRANSData   F5Min[MAX_SS][6];      // 송풍장치 교대 운전 5분 자료
extern TRANSData   P5Min[MAX_SS][6];      // 방지장치 교대 운전 5분 자료
extern TRANSData   E30Min[MAX_SS];        // 배출장치 교대 운전 30분 자료
extern TRANSData   F30Min[MAX_SS];        // 송풍장치 교대 운전 30분 자료
extern TRANSData   P30Min[MAX_SS];        // 방지장치 교대 운전 30분 자료

extern ADC_Info    EInfo[MAX_SS];         // 배출장치 교대 운전 자료
extern ADC_Info    FInfo[MAX_SS];         // 송풍장치 교대 운전 자료
extern ADC_Info    PInfo[MAX_SS];         // 방지장치 교대 운전 자료
extern ADC_InfoN   EInfoInt[MAX_SS];      // 배출장치 교대 운전 자료
extern ADC_InfoN   FInfoInt[MAX_SS];      // 송풍장치 교대 운전 자료
extern ADC_InfoN   PInfoInt[MAX_SS];      // 방지장치 교대 운전 자료

extern uint8_t     Rep5SecCntr;
extern uint8_t     Rep5MinCntr;

extern ADC_Info   AdcInfo[MAX_CH];
extern ADC_InfoN  AdcInfoInt[MAX_CH];

extern CHANNELInfo CHInfo[MAX_CH];
extern uint8_t  ValidADC[MAX_CH];
extern uint8_t  BSStatus[MAX_CH];
extern uint8_t  SStatus[MAX_CH];
extern uint8_t  OPStatus[MAX_CH];

extern int      ADCOffset[MAX_ADC_CH];
extern int      ADCCalVal[MAX_ADC_CH];
extern uint8_t  SensorStatus[MAX_CH];

extern char     ADCCal;

extern char     LoginID [MAXPARSEMSG];
extern char     LoginPWD[MAXPARSEMSG];
extern char     GWCode  [MAXPARSEMSG];
extern char     GWVer   [MAXPARSEMSG];

extern char     PassWD[11];

extern uint8_t  CheckPwd;

extern FTPData  FtpInfo;

extern char     MfgCode[3];
extern char     GWModel[21];
extern char     FWVersion[21];
extern char     FWVerSW[];
extern char     GWModelM[21];
extern char     FWVersionM[21];
extern char     FWVerSWM[];
extern char     GWModelT[21];
extern char     FWVersionT[21];
extern char     FWVerSWT[];
//extern UINT     HashCode[8];
extern char			HashCode[32];

extern uint8_t  DHCPFlag;
extern uint8_t  GWAddr[4];
extern uint8_t  IPAddr[4];
extern uint8_t  NetMask[4];
extern char     ServerIP[MAXPARSEMSG];
extern uint16_t ServerPort;

// added by l.w.i -------------------------------------------------
extern pid_t		pid;
extern uint8_t  transmode[MAX_SS];
extern uint16_t TransTime[MAX_SS];
extern uint8_t  TransFlag[MAX_SS];
extern uint8_t  TransOKFlag[MAX_SS];
extern uint8_t  TimeCFlag;
extern struct tm   TimeCStruct;
extern time_t   Ticks_Cur;
extern time_t   Ticks_New;
extern uint8_t  TickCFlag;
extern uint8_t  DayFlag;
extern uint8_t  DayWrite;
extern uint8_t  DayRead;
extern uint8_t  DayCount;
extern uint8_t  DayMonth[3];
extern uint8_t  DayDate[3];

extern uint16_t startcnt[MAX_SS];        // StartDely / 5
extern uint16_t stopcnt [MAX_SS];         // StopDely / 5
extern uint16_t LocalPort;
extern uint16_t StartDely[MAX_SS];       // 배출가동유예시간 (5분단위)
extern uint16_t StopDely [MAX_SS];        // 방지중지유예시간	(5분단위)
extern uint16_t Eoffon[MAX_CH];  // 배출시설 가동시작 시점
extern uint16_t Ponoff[MAX_CH];  // 방지시설 가동중지 시점
extern uint8_t ErunPrvs[MAX_CH]; // 배출시설 이전가동상태
extern uint8_t ErunCurr[MAX_CH]; // 배출시설 현재가동상태
extern uint8_t PrunPrvs[MAX_CH]; // 방지시설 이전가동상태
extern uint8_t PrunCurr[MAX_CH]; // 방지시설 현재가동상태
extern uint16_t TEoffon[MAX_SS]; // 배출시설 가동시작 시점
extern uint16_t TFoffon[MAX_SS];
extern uint16_t TPoffon[MAX_SS];
extern uint16_t TEonoff[MAX_SS]; // 방지시설 가동중지 시점
extern uint16_t TFonoff[MAX_SS];
extern uint16_t TPonoff[MAX_SS];
extern uint8_t TEErunPrvs[MAX_SS];  // 배출시설 이전가동상태
extern uint8_t TFErunPrvs[MAX_SS];
extern uint8_t TPErunPrvs[MAX_SS];
extern uint8_t TEErunCurr[MAX_SS];  // 배출시설 현재가동상태
extern uint8_t TFErunCurr[MAX_SS];
extern uint8_t TPErunCurr[MAX_SS];
extern uint8_t TEPrunPrvs[MAX_SS];  // 방지시설 이전가동상태
extern uint8_t TFPrunPrvs[MAX_SS];
extern uint8_t TPPrunPrvs[MAX_SS];
extern uint8_t TEPrunCurr[MAX_SS];  // 방지시설 현재가동상태
extern uint8_t TFPrunCurr[MAX_SS];
extern uint8_t TPPrunCurr[MAX_SS];
// ----------------------------------------------------------------
extern uint8_t  GW_Type;

extern char     ComCode [MAXPARSEMSG];
extern char     SmokeStack[MAX_SS][MAXPARSEMSG];
extern char     DataPath  [MAX_SS][15];

extern uint8_t  UartType[10];
extern uint8_t  YearDateTime[7];
extern uint8_t  ConnectionStatus;
extern uint8_t  LinkStatus;
extern uint8_t  LCDOnFlag;
extern uint8_t  LCDOnTimer;
extern uint8_t  LCDOnCntr;
extern uint8_t  LCDType;
extern uint8_t  LED_Flag;

extern int      FirstCH[MAX_SS];
extern int      LastCH [MAX_SS];

//-----------------------------------------------------------------------------------------

extern const char HeaderString[MAX_ID][MAXPARSEMSG];
extern const char ADCTypeString[MAX_ADC_TYPE][MAXPARSEMSG];
extern const char ESPReqString[MAX_ESP_REQ][MAXPARSEMSG];
extern const char UARTTypeString[MAX_UART_TYPE][MAXPARSEMSG];
extern const uint16_t CmdbyCH[16];

typedef struct
{
   char  command[4];
   char  com_code[7];
   char  smoke_stack[3];
   char  total_len[4];
   char  fiv_haf[3];
   char  measure_time[10];
   char  num_item[2];	// 다음에 이어지는 항목의 갯수
   char  dat[1];
} __attribute__ ((packed)) TX_HEADER;

typedef enum
{
   FIV_EVENT = 1,
   FIV_HAF_EVENT,
	DAILY_EVENT,
	DAILYH_EVENT,
	TTIM_EVENT,
} client_event_t;

typedef struct
{
	client_event_t event;
   int   sscode;
	int   mon;
   int   day;
   int   ptr5;
   int   ptr30;
} client_cmd_t;

typedef struct
{
   int   event;
   int   sscode;
   int   flag;
   time_t   tick;
} clientB_cmd_t;
//-----------------------------------------------------------------------------------------
extern void Init_spi(void);


