# RawrXD Autonomous Coding Test
Source file with a known off-by-one bug: computeSum() returns an incorrect result
because the loop iterates one element past the end of the array (i <= n instead of i < n).
This causes undefined behavior / wrong sum for arrays of size n.
*/
static int computeSum(const int* arr, int n) {
    int sum = 0;
    for (int i = 0; i <= n; i++) {  // BUG: should be i < n
        sum += arr[i];
    }
    return sum;
}

int main() {
    int data[] = {1, 2, 3, 4, 5};
    int n = 5;
    int result = computeSum(data, n);
    printf("Sum of %d elements = %d (expected 15)\n", n, result);
    return (result == 15) ? 0 : 1;
}