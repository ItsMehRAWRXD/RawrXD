#include <stdio.h>
#include <stdlib.h>

extern int genesis_generated(int x, int y);

int main(void) {
    // Test 1: min(5, 3) = 3
    int result = genesis_generated(5, 3);
    if (result != 3) {
        fprintf(stderr, "FAIL: min(5,3) = %d, expected 3\n", result);
        return 21;
    }
    
    // Test 2: min(2, 9) = 2
    result = genesis_generated(2, 9);
    if (result != 2) {
        fprintf(stderr, "FAIL: min(2,9) = %d, expected 2\n", result);
        return 22;
    }
    
    // Test 3: min(7, 7) = 7
    result = genesis_generated(7, 7);
    if (result != 7) {
        fprintf(stderr, "FAIL: min(7,7) = %d, expected 7\n", result);
        return 23;
    }
    
    // Test 4: min(0, 10) = 0
    result = genesis_generated(0, 10);
    if (result != 0) {
        fprintf(stderr, "FAIL: min(0,10) = %d, expected 0\n", result);
        return 24;
    }
    
    printf("All genesis_generated tests passed!\n");
    return 0;
}