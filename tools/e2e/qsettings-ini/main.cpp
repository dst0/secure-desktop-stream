// qsettings-ini: read or write keys of a QSettings INI file exactly the way Qt stores them, so
// tools can prepare a portable client's settings without reimplementing Qt's INI escaping.
//
//   qsettings-ini write <file.ini>   JSON on stdin: [{"key": "...", "str"|"int"|"bool"|"bytes_b64": ...}]
//   qsettings-ini read  <file.ini> <key>   prints the value; byte arrays as base64
//
// Exit codes: 0 ok, 1 bad input or I/O error, 2 usage.
#include <QCoreApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSettings>
#include <QTextStream>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments();
    QTextStream err(stderr);
    QTextStream out(stdout);
    if (args.size() < 3 || (args[1] != "write" && args[1] != "read") || (args[1] == "read" && args.size() != 4)) {
        err << "usage: qsettings-ini write <file.ini> < values.json | qsettings-ini read <file.ini> <key>\n";
        return 2;
    }
    QSettings settings(args[2], QSettings::IniFormat);

    if (args[1] == "read") {
        const QVariant value = settings.value(args[3]);
        if (!value.isValid()) {
            return 1;
        }
        if (value.typeId() == QMetaType::QByteArray) {
            out << value.toByteArray().toBase64() << "\n";
        }
        else {
            out << value.toString() << "\n";
        }
        return 0;
    }

    QFile in;
    if (!in.open(stdin, QIODevice::ReadOnly)) {
        err << "cannot read stdin\n";
        return 1;
    }
    QJsonParseError parseError {};
    const QJsonDocument doc = QJsonDocument::fromJson(in.readAll(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isArray()) {
        err << "stdin must be a JSON array of {key, str|int|bool|bytes_b64}\n";
        return 1;
    }
    for (const QJsonValue &item : doc.array()) {
        const QJsonObject obj = item.toObject();
        const QString key = obj.value("key").toString();
        if (key.isEmpty()) {
            err << "entry without a key\n";
            return 1;
        }
        if (obj.contains("bytes_b64")) {
            const auto decoded = QByteArray::fromBase64Encoding(obj.value("bytes_b64").toString().toLatin1(),
                                                                QByteArray::AbortOnBase64DecodingErrors);
            if (!decoded) {
                err << "invalid base64 for " << key << "\n";
                return 1;
            }
            settings.setValue(key, *decoded);
        }
        else if (obj.contains("int")) {
            settings.setValue(key, obj.value("int").toInt());
        }
        else if (obj.contains("bool")) {
            settings.setValue(key, obj.value("bool").toBool());
        }
        else if (obj.contains("str")) {
            settings.setValue(key, obj.value("str").toString());
        }
        else {
            err << "entry " << key << " has no value\n";
            return 1;
        }
    }
    settings.sync();
    return settings.status() == QSettings::NoError ? 0 : 1;
}
