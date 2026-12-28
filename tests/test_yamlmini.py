import unittest

from ansiblevet.yamlmini import YamlError, parse_yaml


class YamlMiniTest(unittest.TestCase):
    def test_block_mapping_and_sequence(self):
        docs = parse_yaml("---\n- name: a\n  apt:\n    name: nginx\n    state: latest\n")
        self.assertEqual(
            docs[0][0], {"name": "a", "apt": {"name": "nginx", "state": "latest"}}
        )

    def test_yaml_1_1_booleans(self):
        doc = parse_yaml("a: yes\nb: no\nc: on\nd: off\ne: true\n")[0]
        self.assertIs(doc["a"], True)
        self.assertIs(doc["b"], False)
        self.assertIs(doc["c"], True)
        self.assertIs(doc["d"], False)
        self.assertIs(doc["e"], True)

    def test_inline_list(self):
        doc = parse_yaml("items: [a, b, 'c d']\n")[0]
        self.assertEqual(doc["items"], ["a", "b", "c d"])

    def test_comments_are_stripped(self):
        doc = parse_yaml("mode: \"0644\"  # readable\n")[0]
        self.assertEqual(doc["mode"], "0644")

    def test_vault_block_scalar(self):
        text = "vars:\n  token: !vault |\n    $ANSIBLE_VAULT;1.1;AES256\n    6234\n"
        doc = parse_yaml(text)[0]
        self.assertIn("$ANSIBLE_VAULT", doc["vars"]["token"])

    def test_multi_document(self):
        docs = parse_yaml("---\na: 1\n---\nb: 2\n")
        self.assertEqual(docs, [{"a": 1}, {"b": 2}])

    def test_tab_indentation_is_an_error(self):
        with self.assertRaises(YamlError):
            parse_yaml("a:\n\tb: 1\n")


if __name__ == "__main__":
    unittest.main()
