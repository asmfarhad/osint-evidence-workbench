"""Compare two OSINT Framework catalogue snapshots locally."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit
import json


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def load(path):
    payload = path.read_bytes()
    document = json.loads(payload)
    rows = []
    def walk(node, parents=(), position=()):
        if 'url' in node:
            rows.append(dict(path=parents[1:], position=position, node=node))
        for index, child in enumerate(node.get('children', [])):
            walk(child, (*parents, node['name']), (*position, index))
    walk(document)
    return payload, document, rows


def index_by(rows, key):
    groups = defaultdict(list)
    for row in rows:
        groups[key(row)].append(row)
    return groups


def signature(row):
    return encode([row['path'], row['node']])


def identity(row):
    return row['path'], row['node']['name'], row['node']['url']


def label(name):
    # Match the upstream parseName algorithm.
    for marker in ['T', 'D', 'R', 'M']:
        name = name.replace(f' ({marker})', '', 1)
    return name


def quality(rows):
    by_url = index_by(rows, lambda row: row['node']['url'])
    by_label = index_by(rows, lambda row: label(row['node']['name']))
    stats = {
        'entries': len(rows),
        'exact_url_values': len(by_url),
        'exact_duplicate_url_groups': sum(len(group) > 1 for group in by_url.values()),
        'identical_full_resource_duplicate_groups': sum(len(group) > 1 for group in index_by(rows, signature).values()),
        'display_label_collision_groups': sum(len(group) > 1 for group in by_label.values()),
        'same_label_different_url_groups': sum(len({row['node']['url'] for row in group}) > 1 for group in by_label.values()),
        'same_url_different_path_groups': sum(len({row['path'] for row in group}) > 1 for group in by_url.values()),
        'resource_url_schemes': dict(Counter(urlsplit(row['node']['url']).scheme.lower() or '(relative)' for row in rows)),
    }
    by_group = Counter('/'.join(row['path'][:1]) for row in rows)
    stats['entries_by_category'] = dict(sorted(by_group.items()))
    return stats


def remove_exact(before, after):
    removed = []
    kept = Counter(signature(row) for row in after)
    for row in before:
        key = signature(row)
        if kept[key]:
            kept[key] -= 1
        else:
            removed.append(row)
    return removed


def summary(before_payload, before_root, before, after_payload, after_root, after):
    old_only = remove_exact(before, after)
    new_only = remove_exact(after, before)
    old_ids, new_ids = index_by(old_only, identity), index_by(new_only, identity)
    global_old, global_new = index_by(before, identity), index_by(after, identity)
    paired = {key for key in old_ids.keys() & new_ids.keys()
              if len(global_old[key]) == 1 and len(global_new[key]) == 1}
    fields = Counter()
    for key in paired:
        old = old_ids[key][0]['node']
        new = new_ids[key][0]['node']
        fields.update(field for field in old.keys() | new.keys()
                      if field not in old or field not in new or old[field] != new[field])
    unmatched_old = [row for row in old_only if identity(row) not in paired]
    unmatched_new = [row for row in new_only if identity(row) not in paired]
    old_sig, new_sig = index_by(before, signature), index_by(after, signature)
    unique_exact = {key for key in old_sig.keys() & new_sig.keys()
                    if len(old_sig[key]) == len(new_sig[key]) == 1}
    index_moves = sum(old_sig[key][0]['position'] != new_sig[key][0]['position']
                      for key in unique_exact)
    before_semantics = sorted(map(signature,before))
    after_semantics = sorted(map(signature,after))
    unchanged = len(before)-len(old_only)
    assert unchanged + len(paired) + len(unmatched_old) == len(before)
    assert unchanged + len(paired) + len(unmatched_new) == len(after)
    return {
        'before_sha256':sha256(before_payload).hexdigest(),
        'after_sha256':sha256(after_payload).hexdigest(),
        'byte_identical':before_payload == after_payload,
        'resource_multiset_equivalent':before_semantics == after_semantics,
        'top_level_before':len(before_root.get('children',[])),
        'top_level_after':len(after_root.get('children',[])),
        'unchanged_resource_rows':unchanged,
        'unique_unchanged_rows_with_shifted_numeric_id':index_moves,
        'metadata_updated_same_identity':len(paired),
        'changed_metadata_fields':dict(sorted(fields.items())),
        'unpaired_old_rows':len(unmatched_old),
        'unpaired_new_rows':len(unmatched_new),
        'before':quality(before), 'after':quality(after),
    }


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('before',type=Path)
    parser.add_argument('after',type=Path)
    args=parser.parse_args()
    print(json.dumps(summary(*load(args.before),*load(args.after)),indent=2,ensure_ascii=False))


if __name__=='__main__':
    main()
