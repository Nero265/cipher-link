using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text;

namespace CipherLink.Core.Algorithms
{
    /// <summary>
    /// Port of the Briceno/Goldberg/Wagner pedagogical A5/1 implementation
    /// (Copyright 1998-1999 Marc Briceno, Ian Goldberg, David Wagner).
    /// referenca: https://git.gnumonks.org/cgit/airprobe/plain/A5.1/C/A5.1.c
    /// </summary>
    internal sealed class A51Keystream
    {
        #region Register masks

        private const uint R1Mask = 0x07FFFF; //19
        private const uint R2Mask = 0x03FFFF; // 22
        private const uint R3Mask = 0x7FFFF; // 23

        #endregion

        #region Clock control (majority)

        private const uint R1Mid = 0x000100; // 8
        private const uint R2Mid = 0x000400; // 10
        private const uint R3Mid = 0x000400; // 10

        #endregion

        #region Taps bits

        private const uint R1Taps = 0x072000; // {13, 16, 17, 18}
        private const uint R2Taps = 0x300000; // {20, 21}
        private const uint R3Taps = 0x700080; // {7, 20, 21, 22}

        #endregion

        #region Output bits
        // the highest bit of each register
        private const uint R1Out = 0x040000;
        private const uint R2Out = 0x200000; 
        private const uint R3Out = 0x400000;

        #endregion
        
        //Shift registers as global variables
        private uint _r1, _r2, _r3;

        public A51Keystream(byte[] key, uint frame)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (key.Length != 8)
                throw new ArgumentException("A5/1 key must be 8 bytes (64 bits).", nameof(key));

            for (int i = 0; i < 64; i++)
            {
                ClockAll();
                XorIn((uint)((key[i / 8] >> (i & 7)) & 1));
            }

            for (int i = 0; i < 22; i++)
            {
                ClockAll();
                XorIn((frame >> i) & 1);
            }

            for (int i = 0; i < 100; i++)
                Clock();
        }

        /// <summary>
        /// Clocks the registers once and returns one keystream bit (0 or 1).
        /// </summary>
        /// <returns></returns>
        /// <exception cref="NotImplementedException"></exception>
        public int NextBit()
        {
            Clock();
            return (int)(Parity(_r1 & R1Out) ^ Parity(_r2 & R2Out) ^ Parity(_r3 & R3Out));
        }

        private void XorIn(uint bit)
        {
            _r1 ^= bit;
            _r2 ^= bit;
            _r3 ^= bit;
        }

        private void ClockAll()
        {
            _r1 = ClockOne(_r1, R1Mask, R1Taps);
            _r2 = ClockOne(_r2, R2Mask, R2Taps);
            _r3 = ClockOne(_r3, R3Mask, R3Taps);
        }

        private void Clock()
        {
            uint maj = Majority();
            if (Bit(_r1, R1Mid) == maj) _r1 = ClockOne(_r1, R1Mask, R1Taps);
            if (Bit(_r2, R2Mid) == maj) _r2 = ClockOne(_r2, R2Mask, R2Taps);
            if (Bit(_r3, R3Mid) == maj) _r3 = ClockOne(_r3, R3Mask, R3Taps);
        }

        private uint Majority()
        {
            uint sum = Bit(_r1, R1Mid) + Bit(_r2, R2Mid) + Bit(_r3, R3Mid);
            return sum >= 2 ? 1u : 0u;
        }

        private static uint ClockOne(uint reg, uint mask, uint taps)
            => ((reg << 1) & mask) | Parity(reg & taps);

        private static uint Bit(uint reg, uint mask) => (reg & mask) != 0 ? 1u : 0u;

        private static uint Parity(uint x) => (uint)(BitOperations.PopCount(x) & 1);
    }
}
