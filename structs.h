/*typedef struct
{
	char	Mvalue[6];	// 측정값
	char	Dstate;			// 자료상태 (8:점검중, 4:전원단절, 2:통신불량, 1:비정상범위, 0:정상)
	char	Rstate;			// 가동상태 (0:미가동, 1:가동)
} MEASURE;	// 측정자료

MEASURE		data5sec[60][MAX_CH];*/

#ifdef GATEWAY
#define PUBLIC
#else
#define PUBLIC extern
#endif

typedef struct
{
	char	Fcode[6];		// 시설코드
	char	Pcode[6];		// 방지코드
	char	Mvalue[7];	// 측정값
	char	Icode;			// 측정항목
	char	Dstate;			// 자료상태
	char	Rstate;			// 가동상태
	char	Pstate;			// 방지시설정상여부
} __attribute__ ((packed)) ITEMS;	// 항목

typedef struct
{
	char		Process;
	char		Datetime[11];	// YYMMDDhhmm
	ITEMS		Item[MAX_CH];
	ITEMS		EItem[MAX_SS];
   ITEMS    FItem[MAX_SS];
   ITEMS    PItem[MAX_SS];
 } __attribute__ ((packed)) REPORTDATA;	// 보고자료


PUBLIC REPORTDATA	data5min;      // data_process가 사용
PUBLIC REPORTDATA	data30min;     // data_process가 사용

PUBLIC REPORTDATA	data5minA;     // tcp_clientA가 사용
PUBLIC REPORTDATA	data30minA;    // tcp_clientA가 사용

PUBLIC REPORTDATA	data5minS;     // tcp_server가 사용
PUBLIC REPORTDATA	data30minS;    // tcp_server가 사용

PUBLIC REPORTDATA	data5minU;     // uart1_process가 사용
PUBLIC REPORTDATA	data30minU;    // uart1_processr가 사용

typedef struct
{
	char	Fcode[6];		// 시설코드
	char	Icode;			// 측정항목
} ITEMSDAILY;

PUBLIC ITEMSDAILY		daily5min[MAX_CH];
PUBLIC ITEMSDAILY		daily30min[MAX_CH];
PUBLIC ITEMSDAILY		daily5minS[MAX_CH];
PUBLIC ITEMSDAILY		daily30minS[MAX_CH];

/*typedef struct
{
	uint16_t	norm;		// 정상 건수
	uint16_t	abno;		// 비정상 건수
	uint16_t	comm;		// 통신불량 건수
	uint16_t	fail;		// 전원단절 건수
	uint16_t	chck;		// 점검중 건수
	uint16_t	total;	// 총합계(288 또는 48)
} DATA_STATUS;	// 자료상태 통계

PUBLIC DATA_STATUS		DataStatus5min[MAX_CH];
PUBLIC DATA_STATUS		DataStatus30min[MAX_CH];*/

typedef struct
{
	char				command[4];			// 명령어
	char				com_code[7];		// 사업장코드
	char				smoke_stack[3];	// 굴뚝코드
	char				total_len[4];		// 전체길이
	char				fiv_haf[3];			// 자료구분
	char				date[8];				// 마감일 기준일자
	char				num_daily[3];		// 일자료 건수
	char				num_tdah[3];		// TDAH 건수
	char				num_tofh[3];		// TOFH 건수
	char				num_item[2];		// 항목의 갯수
} __attribute__ ((packed)) DAILY_CMMD;	// 일일마감자료 보고

typedef struct
{
	char	Fcode[5];			// 시설코드
	char	Icode;				// 측정항목
	char	normal[3];		// 정상 건수
	char	abnorm[3];		// 비정상 건수
	char	commerr[3];		// 통신불량 건수
	char	pwrfail[3];		// 전원단절 건수
	char	check[3];			// 점검중 건수
} __attribute__ ((packed)) DAILY_ITEM;	// 일일마감자료 항목

//PUBLIC DAILY_CMMD		cmmdA_tddh;
//PUBLIC DAILY_ITEM		itemA_tddh[MAX_CH];		// 일일마감자료 항목 (CLIENTA가 사용)

//PUBLIC DAILY_CMMD		cmmdB_tddh;
//PUBLIC DAILY_ITEM		itemB_tddh[MAX_CH];		// 일일마감자료 항목 (CLIENTB가 사용)

PUBLIC DAILY_CMMD		cmmdS_tddh;
PUBLIC DAILY_ITEM		itemS_tddh[MAX_CH];		// 일일마감자료 항목 (SERVER가 사용)

typedef struct
{
	char	Time[4+1];		// 시분(HHMM)
} __attribute__ ((packed)) TOFH_TM;	// 전원단절구간자료리스트

typedef struct
{
	char			Process;
	char			Year[8+1];		// 년도(YYYYMMDD)
	uint16_t	Count;				// 전원단절건수
	TOFH_TM		Data[288];		// 시분
} __attribute__ ((packed)) TOFH_FIV;	// 전원단절구간자료 5min

typedef struct
{
	char			Process;
	char			Year[8+1];		// 년도(YYYYMMDD)
	uint16_t	Count;				// 전원단절건수
	TOFH_TM		Data[48];			// 시분
} __attribute__((packed)) TOFH_HAF;	// 전원단절구간자료 30min

PUBLIC TOFH_FIV		tofhFIV[MAX_SS][12][31];
PUBLIC TOFH_HAF		tofhHAF[MAX_SS][12][31];

typedef struct
{
	char	command[4];
	char	com_code[7];
	char	smoke_stack[3];
	char	total_len[4];
	char	fiv_haf[3];
	char	measure_time[10];
	char	num_item[2];	// 다음에 이어지는 항목의 갯수
} __attribute__((packed)) CMMD_TYPE;

typedef struct
{
	char	sisul_code[5];			// 시설코드
	char	item_code;					// 측정항목
	char	measure_val[6];			// 측정값
	char	measure_status;			// 자료상태
	char	run_status;					// 가동상태
	char	pfacility_status;		// 방지시설정상여부
} __attribute__ ((packed)) ITEM_TYPE;

//PUBLIC CMMD_TYPE		cmmdA_tdah;					// TDAH (CLIENTA가 사용)
//PUBLIC ITEM_TYPE		itemA_tdah[MAX_CH];

//PUBLIC CMMD_TYPE		cmmdB_tfdh;					// TFDH (CLIENTB가 사용)
//PUBLIC ITEM_TYPE		itemB_tfdh[MAX_CH];

PUBLIC CMMD_TYPE		cmmdS_tduh;					// TDUH (SERVER가 사용)
PUBLIC ITEM_TYPE		itemS_tduh[MAX_CH];

typedef struct
{
	char	Fcode[6];		// 시설코드
	char	Icode;			// 측정항목
	char	Rstate;			// 가동상태 (0:미가동, 1~6:가동)
	char	Pstate;			// 방지시설정상여부 (0:비정상, 1:정상, 3:해당없음, 8:비정상유예, 9:비정상유예)
} __attribute__ ((packed)) TNOHS;	// 항목

typedef struct
{
	char		Process;
	char		Datetime[11];	// YYMMDDhhmm
	TNOHS		Item[MAX_CH];
	TNOHS		EItem;
} __attribute__ ((packed)) REPORTTNOH;	// 보고자료

PUBLIC REPORTTNOH	tnoh30min;

typedef struct
{
	char	sisul_code[5];			// 시설코드
	char	item_code;					// 측정항목
	char	run_status;					// 가동상태 (0:미가동, 1~6:가동)
	char	pfacility_status;		// 방지시설정상여부 (0:비정상, 1:정상, 3:해당없음, 8:비정상유예, 9:비정상유예)
} __attribute__ ((packed)) ITEM_TNOH;

typedef struct
{
	char			command[4];
	char			com_code[7];
	char			smoke_stack[3];
	char			total_len[4];
	char			fiv_haf[3];
	char			measure_time[10];
	char			num_item[2];	// 다음에 이어지는 항목의 갯수
} __attribute__ ((packed)) CMMD_TNOH;

//PUBLIC CMMD_TNOH		cmmdA_tnoh;						// TNOH (CLIENTB가 사용)
//PUBLIC ITEM_TNOH		itemA_tnoh[MAX_CH];

//PUBLIC CMMD_TNOH		cmmdB_tnoh;						// TNOH (CLIENTB가 사용)
//PUBLIC ITEM_TNOH		itemB_tnoh[MAX_CH];

PUBLIC CMMD_TNOH		cmmdS_tnoh;						// TNOH (SERVER가 사용)
PUBLIC ITEM_TNOH		itemS_tnoh[MAX_CH];

typedef struct
{
	char	command[4];			// 명령어
	char	com_code[7];		// 사업장코드
	char	smoke_stack[3];	// 굴뚝코드
	char	total_len[4];		// 전체길이
	char	fiv_haf[3];			// 자료구분
	char	date[8];				// 전원단절 기준일자
	char	num_time[3];		// 전원단절 건수
	char	time[288][4];		// 전원단절 시간
} __attribute__ ((packed)) TOFH_TYPE;

PUBLIC TOFH_TYPE		cmmdB_tofh;	// TOFH (CLIENTB가 사용)
PUBLIC TOFH_TYPE		cmmdS_tofh;	// TOFH (SERVER가 사용)

typedef struct
{
	char				command[4];			// 명령어
	char				com_code[7];		// 사업장코드
	char				smoke_stack[3];	// 굴뚝코드
	char				total_len[4];		// 전체길이
} TTIM_TYPE;	// 서버시간 조회요청

PUBLIC TTIM_TYPE		cmmdA_ttim;	// TTIM (CLIENTA가 사용)

typedef struct
{
	char				command[4];			// 명령어
	char				com_code[7];		// 사업장코드
	char				smoke_stack[3];	// 굴뚝코드
	char				total_len[4];		// 전체길이
	char				servertime[12];	// 서버시간
	char				crc[2];					// CRC
} PTIM_TYPE;	// 서버시간 조회응답

PUBLIC PTIM_TYPE		recvA_ptim;	// PTIM (CLIENTA가 사용)

//---------------------------------------------------------------------------------------------------------------------
void Clear_tofhFiv(int i, int j, int idx);
void Clear_tofhHaf(int i, int j, int idx);

