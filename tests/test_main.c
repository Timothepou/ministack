#include <stdio.h>

#include "minitest.h"

int mt_checks;
int mt_failures;

void suite_base(void);
void suite_proto(void);
void suite_tcp(void);
void suite_app(void);

int main(void)
{
    printf("base\n");
    suite_base();
    printf("proto\n");
    suite_proto();
    printf("tcp\n");
    suite_tcp();
    printf("app\n");
    suite_app();
    printf("\n%d verifications, %d echec(s)\n", mt_checks, mt_failures);
    return mt_failures == 0 ? 0 : 1;
}
