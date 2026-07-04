
/*
 * SHA-256 37-Step Compression Function
 *
 * Purpose:
 *    This code implements a 37-step SHA-256 compression function. 
 *    It computes hash values for two 16-word message blocks to verify whether a collision occurs.
 *
 * Dependencies:
 *    - Standard C++ libraries: <iostream>, <iomanip>, <vector>
 *
 * Compilation:
 *    Use any C++11 (or later) compatible compiler. For example:
 *        g++ -std=c++11 -o sha37 sha-256-37-trail-verification.cpp
 *
 * Running:
 *    ./sha37
 *    The program will output the hash values of the two predefined 16-word message blocks.
 *    You can modify the message blocks or initial hash values in main() for different tests.
 *
 */


#include <iomanip>
#include <iostream>
#include <stdint.h>
#include <vector>

using namespace std;

const uint32_t K[] = {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

std::vector<uint32_t> H;

uint32_t W[64];

std::vector<uint32_t> hash_block(8);

uint32_t a, b, c, d, e, f, g, h;

uint32_t T1, T2;

const void init_hash(uint32_t h0[])
{

    H.push_back(h0[0]);
    H.push_back(h0[1]);
    H.push_back(h0[2]);
    H.push_back(h0[3]);
    H.push_back(h0[4]);
    H.push_back(h0[5]);
    H.push_back(h0[6]);
    H.push_back(h0[7]);
}

const uint32_t ROTR(const uint32_t &n, const uint32_t &x)
{
    return (x >> n) | (x << (32 - n));
}

const uint32_t SHR(const uint32_t &n, const uint32_t &x)
{
    return x >> n;
}

const uint32_t Ch(const uint32_t &x, const uint32_t &y, const uint32_t &z)
{
    return (x & y) ^ (~x & z);
}

const uint32_t Maj(const uint32_t &x, const uint32_t &y, const uint32_t &z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}

const uint32_t lsigma0(const uint32_t &x)
{
    return ROTR(2, x) ^ ROTR(13, x) ^ ROTR(22, x);
}

const uint32_t lsigma1(const uint32_t &x)
{
    return ROTR(6, x) ^ ROTR(11, x) ^ ROTR(25, x);
}

const uint32_t ssigma0(const uint32_t &x)
{
    return ROTR(7, x) ^ ROTR(18, x) ^ SHR(3, x);
}

const uint32_t ssigma1(const uint32_t &x)
{
    return ROTR(17, x) ^ ROTR(19, x) ^ SHR(10, x);
}

const void compute_hash(std::vector<uint32_t> M)
{
    for (int t = 0; t <= 15; ++t)
        W[t] = M[t]; // M^i in spec
    for (int t = 16; t <= 63; ++t)
        W[t] = ssigma1(W[t - 2]) + W[t - 7] + ssigma0(W[t - 15]) + W[t - 16];

    // Initialise
    a = H[0];
    b = H[1];
    c = H[2];
    d = H[3];
    e = H[4];
    f = H[5];
    g = H[6];
    h = H[7];

    // Step function: 37 step
    for (int t = 0; t <= 36; ++t)
    {
        T1 = h + lsigma1(e) + Ch(e, f, g) + K[t] + W[t];
        T2 = lsigma0(a) + Maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }

    // Finalization
    hash_block[0] = a + H[0];
    hash_block[1] = b + H[1];
    hash_block[2] = c + H[2];
    hash_block[3] = d + H[3];
    hash_block[4] = e + H[4];
    hash_block[5] = f + H[5];
    hash_block[6] = g + H[6];
    hash_block[7] = h + H[7];
}


const void output_hash()
{
    for (int i = 0; i < 8; ++i)
        std::cout << std::hex << std::setw(8) << std::setfill('0') << hash_block[i] << " ";
    std::cout << std::endl;
}

int main()
{
    uint32_t h0[] = {0xf4252be, 0xe2d5d87a, 0x56b40fde, 0x6ab7e678, 0x3dfb0dcf, 0x6ac73c9d, 0x587ec5f5, 0x67bbd7dc};
    
    std::vector<uint32_t> W0;
    W0.push_back(0x5a69a8e4);
    W0.push_back(0x45ff466e);
    W0.push_back(0xafec8126);
    W0.push_back(0x2d74afe7);
    W0.push_back(0x54780c76);
    W0.push_back(0x94b9dae7);
    W0.push_back(0x675ce76b);
    W0.push_back(0x107ffeb9);
    W0.push_back(0xbe7baa67);
    W0.push_back(0x2653bae8);
    W0.push_back(0x45b576c8);
    W0.push_back(0xde40fc1);
    W0.push_back(0x2d9ea187);
    W0.push_back(0x26b93c1b);
    W0.push_back(0x31f1ac39);
    W0.push_back(0x24de0094);

    init_hash(h0);
    compute_hash(W0);
    output_hash();

    std::vector<uint32_t> W1;

    W1.push_back(0x5a69a8e4);
    W1.push_back(0x45ff466e);
    W1.push_back(0xafec8126);
    W1.push_back(0x2d74afe7);
    W1.push_back(0x54780c76);
    W1.push_back(0x94b9dae7);
    W1.push_back(0x873ee7a6);
    W1.push_back(0x108002b9);
    W1.push_back(0xbe7baa67);
    W1.push_back(0x28d3bae9);
    W1.push_back(0x45b576c8);
    W1.push_back(0xde40fc1);
    W1.push_back(0x2d9ea187);
    W1.push_back(0x26b93c1b);
    W1.push_back(0x31f1a839);
    W1.push_back(0x24de0094);

    init_hash(h0);
    compute_hash(W1);
    output_hash();
}


// // last 32 bits of h0 are fixed to 0
// uint32_t h0[] = {0x5ba8176b, 0x8dd73e67, 0xad0461df, 0x589e6a66, 0x6f9f2a, 0x4946c6e5, 0x2c3dc72c, 0x00000000};

// std::vector<uint32_t> W0;
// W0.push_back(0x839bb15d);
// W0.push_back(0x8ea0ec28);
// W0.push_back(0xd1bec27);
// W0.push_back(0x3bce7423);
// W0.push_back(0x42610e72);
// W0.push_back(0xf2bbc354);
// W0.push_back(0x72499d49);
// W0.push_back(0x7ffeb8);
// W0.push_back(0x67efebed);
// W0.push_back(0xb70db9b8);
// W0.push_back(0xf511aacc);
// W0.push_back(0x941c0fa1);
// W0.push_back(0x2c9ea187);
// W0.push_back(0x3cf93c1b);
// W0.push_back(0x31f1ac39);
// W0.push_back(0x24de0094);

// init_hash(h0);
// compute_hash(W0);
// output_hash();

// std::vector<uint32_t> W1;
// W1.push_back(0x839bb15d);
// W1.push_back(0x8ea0ec28);
// W1.push_back(0xd1bec27);
// W1.push_back(0x3bce7423);
// W1.push_back(0x42610e72);
// W1.push_back(0xf2bbc354);
// W1.push_back(0x922b9d84);
// W1.push_back(0x8002b8);
// W1.push_back(0x67efebed);
// W1.push_back(0xb98db9b9);
// W1.push_back(0xf511aacc);
// W1.push_back(0x941c0fa1);
// W1.push_back(0x2c9ea187);
// W1.push_back(0x3cf93c1b);
// W1.push_back(0x31f1a839);
// W1.push_back(0x24de0094);

// init_hash(h0);
// compute_hash(W1);
// output_hash();
