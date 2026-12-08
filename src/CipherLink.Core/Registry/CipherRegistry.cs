using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Registry
{
    public sealed class CipherRegistry
    {
        private readonly Dictionary<string, CipherDescriptor> _items = new(StringComparer.OrdinalIgnoreCase);

        public IReadOnlyCollection<string> Names => _items.Keys;

        public void Register(CipherDescriptor descriptor)
        {
            if (!_items.TryAdd(descriptor.Name, descriptor))
                throw new InvalidOperationException($"Cipher '{descriptor.Name}' is already registered.");
        }

        public CipherDescriptor Get(string name) =>
            _items.TryGetValue(name, out var d)
                ? d
                : throw new KeyNotFoundException($"Unknown cipher '{name}'.");

        public bool TryGet(string name, out CipherDescriptor? descriptor) =>
            _items.TryGetValue(name, out descriptor);
    }
}
