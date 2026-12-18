#include <QApplication>
#include <QCloseEvent>
#include <QColor>
#include <QIcon>
#include <QCoreApplication>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QMainWindow>
#include <QWidget>
#include <QTabWidget>
#include <QElapsedTimer>
#include <QTimer>
#include <QStyle>
#include <QTableWidgetItem>
#include <QSettings>
#include <QSaveFile>
#include <QTextStream>
#include <QStringConverter>
#include <QAction>
#include <QHash>
#include <QDesktopServices>
#include <QUrl>
#ifdef Q_OS_WIN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#endif

class MainWindow final : public QMainWindow {
    QLineEdit *targetEdit{};
    QLabel *summary{};
    QLabel *etaLabel{};
    QLabel *stateLabel{};
    QProgressBar *progress{};
    QTableWidget *results{};
    QTableWidget *processTable{};
    QLineEdit *processSearch{};
    QTimer *processTimer{};
    QHash<quint32, quint64> previousCpu;
    quint64 previousSystemCpu{};
    QPushButton *fileButton{};
    QPushButton *folderButton{};
    QPushButton *processButton{};
    QPushButton *stopButton{};
    QLineEdit *canaryDirectory{};
    QLineEdit *canaryFile{};
    QLabel *canaryStatus{};
    QProcess *canaryProcess{};
    QProcess *scanProcess{};
    QSystemTrayIcon *tray{};
    QTimer *etaTimer{};
    QLineEdit *licenseEdit{};
    QLabel *licenseStatus{};
    QPushButton *proExportButton{};
    QElapsedTimer scanClock;
    QByteArray outputBuffer;
    int latestScanned{};
    int latestTotal{};
    int latestSkipped{};
    QString currentScope;

    QString appFile(const QString &name) const {
        return QDir(QCoreApplication::applicationDirPath()).filePath(name);
    }
    QString enginePath() const {
        const QString besideApp = appFile("klewi-engine.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_ENGINE");
    }
    QString canaryPath() const {
        const QString besideApp = appFile("klewi-canary.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_CANARY");
    }
    QString formatDuration(double seconds) const {
        const int value = qMax(0, static_cast<int>(seconds));
        if (value < 60) return QString("%1 s").arg(value);
        return QString("%1 min %2 s").arg(value / 60).arg(value % 60);
    }
    void setScanButtons(bool enabled) {
        fileButton->setEnabled(enabled);
        folderButton->setEnabled(enabled);
        processButton->setEnabled(enabled);
        stopButton->setEnabled(!enabled);
    }
    void updateEta() {
        if (!scanProcess || scanProcess->state() == QProcess::NotRunning) return;
        if (latestTotal <= 0) {
            etaLabel->setText("Подсчёт объектов…");
            return;
        }
        const double elapsed = scanClock.elapsed() / 1000.0;
        const double rate = latestScanned > 0 ? latestScanned / qMax(0.1, elapsed) : 0.0;
        const int remaining = qMax(0, latestTotal - latestScanned);
        const QString eta = rate > 0.0 ? formatDuration(remaining / rate) : "вычисление…";
        etaLabel->setText(QString("Прошло %1 · осталось ~%2 · %3 объектов/с")
            .arg(formatDuration(elapsed), eta, rate > 0.0 ? QString::number(rate, 'f', 1) : "—"));
    }
    void addFinding(const QJsonObject &item) {
        QStringList reasons;
        for (const QJsonValue &reason : item.value("reasons").toArray()) reasons << reason.toString();
        const int row = results->rowCount();
        results->insertRow(row);
        const QString status = item.value("status").toString();
        const QStringList cells{
            status, item.value("category").toString(),
            QString::number(item.value("score").toInt()) + "/100",
            item.value("path").toString(), item.value("sha256").toString(),
            reasons.join("; ")
        };
        for (int column = 0; column < cells.size(); ++column) {
            auto *cell = new QTableWidgetItem(cells[column]);
            if (column == 0 && (status == "DANGEROUS" || status == "THREAT_TEST"))
                cell->setForeground(QColor("#b42318"));
            else if (column == 0 && status == "SUSPICIOUS")
                cell->setForeground(QColor("#9a6700"));
            results->setItem(row, column, cell);
        }
    }
    void handleOutputLine(const QByteArray &line) {
        QJsonParseError error;
        const auto doc = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !doc.isObject()) return;
        const QJsonObject object = doc.object();
        const QString type = object.value("type").toString();
        if (type == "progress") {
            latestScanned = object.value("scanned").toInt();
            latestTotal = object.value("total").toInt();
            latestSkipped = object.value("skipped").toInt();
            progress->setRange(0, qMax(1, latestTotal));
            progress->setValue(latestScanned);
            summary->setText(QString("%1 / %2 · пропущено %3")
                .arg(latestScanned).arg(latestTotal).arg(latestSkipped));
            updateEta();
            return;
        }
        if (type != "report") return;
        latestScanned = object.value("scanned").toInt();
        latestSkipped = object.value("skipped").toInt();
        const QJsonArray findings = object.value("findings").toArray();
        summary->setText(QString("Проверено %1 · отмечено %2 · пропущено %3")
            .arg(latestScanned).arg(object.value("flagged").toInt()).arg(latestSkipped));
        progress->setRange(0, 1);
        progress->setValue(1);
        etaLabel->setText("Завершено за " + formatDuration(scanClock.elapsed() / 1000.0));
        results->setRowCount(0);
        for (const QJsonValue &value : findings) addFinding(value.toObject());
    }
    void readScanOutput() {
        if (!scanProcess) return;
        outputBuffer += scanProcess->readAllStandardOutput();
        while (true) {
            const qsizetype newline = outputBuffer.indexOf('\n');
            if (newline < 0) break;
            const QByteArray line = outputBuffer.left(newline).trimmed();
            outputBuffer.remove(0, newline + 1);
            if (!line.isEmpty()) handleOutputLine(line);
        }
    }
    void finishScan(int exitCode, QProcess::ExitStatus exitStatus) {
        readScanOutput();
        if (!outputBuffer.trimmed().isEmpty()) handleOutputLine(outputBuffer.trimmed());
        outputBuffer.clear();
        etaTimer->stop();
        setScanButtons(true);
        stateLabel->setText("Готово");
        scanProcess->deleteLater();
        scanProcess = nullptr;
        if (exitStatus != QProcess::NormalExit || exitCode != 0) {
            stateLabel->setText("Ошибка проверки");
            QMessageBox::warning(this, "Klewi", "Не удалось завершить проверку. Проверьте путь и права доступа.");
        }
    }
    void startScan(const QStringList &arguments, const QString &scope) {
        const QString engine = enginePath();
        if (engine.isEmpty() || !QFileInfo::exists(engine)) {
            QMessageBox::critical(this, "Klewi", "Не найден klewi-engine.exe рядом с программой.");
            return;
        }
        if (scanProcess) return;
        currentScope = scope;
        results->setRowCount(0);
        latestScanned = latestTotal = latestSkipped = 0;
        outputBuffer.clear();
        progress->setRange(0, 0);
        summary->setText("Подготовка…");
        etaLabel->setText("Оценка времени появится после подсчёта объектов.");
        stateLabel->setText("Проверка: " + scope);
        setScanButtons(false);
        scanClock.start();
        scanProcess = new QProcess(this);
        connect(scanProcess, &QProcess::readyReadStandardOutput, this, [this] { readScanOutput(); });
        connect(scanProcess, &QProcess::readyReadStandardError, this, [this] {
            const QString error = QString::fromUtf8(scanProcess->readAllStandardError()).trimmed();
            if (!error.isEmpty()) stateLabel->setText(error);
        });
        connect(scanProcess, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int code, QProcess::ExitStatus status) { finishScan(code, status); });
        scanProcess->start(engine, arguments);
        etaTimer->start(500);
    }
    void scanFile() {
        const QString selected = QFileDialog::getOpenFileName(this, "Выбрать файл");
        if (!selected.isEmpty()) {
            targetEdit->setText(selected);
            startScan({selected}, "файла");
        }
    }
    void scanFolder() {
        const QString selected = QFileDialog::getExistingDirectory(this, "Выбрать папку");
        if (!selected.isEmpty()) {
            targetEdit->setText(selected);
            startScan({selected}, "папки");
        }
    }
    void scanProcesses() {
        startScan({"--processes"}, "процессов");
    }
    void stopScan() {
        if (scanProcess && scanProcess->state() != QProcess::NotRunning) {
            stateLabel->setText("Остановка…");
            scanProcess->terminate();
            QTimer::singleShot(2000, this, [this] {
                if (scanProcess && scanProcess->state() != QProcess::NotRunning)
                    scanProcess->kill();
            });
        }
    }
    void createCanary() {
        const QString tool = canaryPath(), dir = canaryDirectory->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || dir.isEmpty()) {
            QMessageBox::warning(this, "Canary Wallet", "Укажите папку и проверьте наличие klewi-canary.exe.");
            return;
        }
        QProcess process;
        process.start(tool, {"create", dir});
        if (!process.waitForStarted(5000) || !process.waitForFinished(10000) || process.exitCode() != 0) {
            QMessageBox::warning(this, "Canary Wallet", QString::fromUtf8(process.readAllStandardError()));
            return;
        }
        canaryFile->setText(QDir(dir).filePath("wallet.dat"));
        canaryStatus->setText("Тестовый файл создан. Ключей и средств нет.");
    }
    void startCanaryWatch() {
        const QString tool = canaryPath(), file = canaryFile->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || !QFileInfo::exists(file)) {
            QMessageBox::warning(this, "Canary Wallet", "Сначала создайте или выберите тестовый wallet.dat.");
            return;
        }
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) return;
        canaryProcess = new QProcess(this);
        connect(canaryProcess, &QProcess::readyReadStandardOutput, this, [this] {
            const QString out = QString::fromUtf8(canaryProcess->readAllStandardOutput()).trimmed();
            if (out.contains("CANARY_TRIGGERED"))
                canaryStatus->setText("Сработал маркер. Проверьте klewi-canary-events.jsonl.");
            else if (out.contains("WATCHING"))
                canaryStatus->setText("Контроль изменений и удаления. Обычное чтение не фиксируется.");
        });
        connect(canaryProcess, &QProcess::readyReadStandardError, this, [this] {
            canaryStatus->setText(QString::fromUtf8(canaryProcess->readAllStandardError()).trimmed());
        });
        canaryProcess->start(tool, {"watch", file});
        if (!canaryProcess->waitForStarted(5000)) {
            canaryStatus->setText("Не удалось запустить монитор.");
            return;
        }
        canaryStatus->setText("Запуск монитора…");
    }
    void stopCanaryWatch() {
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) {
            canaryProcess->terminate();
            if (!canaryProcess->waitForFinished(2000)) canaryProcess->kill();
        }
        if (canaryStatus) canaryStatus->setText("Монитор остановлен.");
    }

    bool verifyProKey(const QString &key, QString *licenseId = nullptr) {
        const QString engine = enginePath();
        if (engine.isEmpty() || !QFileInfo::exists(engine)) return false;
        QProcess verifier;
        verifier.start(engine, {"--verify-license", key});
        if (!verifier.waitForStarted(5000) || !verifier.waitForFinished(10000)) {
            verifier.kill();
            return false;
        }
        if (verifier.exitStatus() != QProcess::NormalExit || verifier.exitCode() != 0)
            return false;
        const QString output = QString::fromUtf8(verifier.readAllStandardOutput()).trimmed();
        if (!output.startsWith("VALID:")) return false;
        if (licenseId) *licenseId = output.mid(6).trimmed();
        return true;
    }
    void loadProLicense() {
        QSettings settings("Klewi", "KlewiAntivirus");
        const QString key = settings.value("pro/licenseKey").toString();
        QString id;
        const bool active = !key.isEmpty() && verifyProKey(key, &id);
        proExportButton->setEnabled(active);
        licenseStatus->setText(active
            ? QString("Klewi Pro активирован · %1 · без срока действия").arg(id)
            : "Бесплатная версия · лицензия Pro не активирована");
    }
    void activatePro() {
        const QString key = licenseEdit->text().trimmed();
        QString id;
        if (!verifyProKey(key, &id)) {
            QMessageBox::warning(this, "Klewi Pro", "Ключ недействителен. Проверьте его и повторите попытку.");
            return;
        }
        QSettings settings("Klewi", "KlewiAntivirus");
        settings.setValue("pro/licenseKey", key);
        proExportButton->setEnabled(true);
        licenseStatus->setText(QString("Klewi Pro активирован · %1 · без срока действия").arg(id));
        QMessageBox::information(this, "Klewi Pro", "Лицензия успешно активирована на этом компьютере.");
    }
    void exportReportCsv() {
        if (!proExportButton->isEnabled()) return;
        const QString path = QFileDialog::getSaveFileName(this, "Экспорт отчёта Klewi Pro",
            "Klewi-report.csv", "CSV (*.csv)");
        if (path.isEmpty()) return;
        QSaveFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QMessageBox::warning(this, "Экспорт отчёта", "Не удалось создать файл отчёта.");
            return;
        }
        file.write("\xEF\xBB\xBF", 3);
        QTextStream stream(&file);
        stream.setEncoding(QStringConverter::Utf8);
        auto field = [](QString value) {
            value.replace("\"", "\"\"");
            return "\"" + value + "\"";
        };
        stream << "Статус;Категория;Риск;Файл / процесс;SHA-256;Причина\n";
        for (int row = 0; row < results->rowCount(); ++row) {
            QStringList values;
            for (int col = 0; col < results->columnCount(); ++col)
                values << field(results->item(row, col) ? results->item(row, col)->text() : QString());
            stream << values.join(';') << "\n";
        }
        stream.flush();
        if (!file.commit()) {
            QMessageBox::warning(this, "Экспорт отчёта", "Не удалось сохранить отчёт.");
            return;
        }
        QMessageBox::information(this, "Экспорт отчёта", "CSV-отчёт сохранён.");
    }

    static quint64 fileTimeValue(const FILETIME &time) {
        ULARGE_INTEGER value{};
        value.LowPart = time.dwLowDateTime;
        value.HighPart = time.dwHighDateTime;
        return value.QuadPart;
    }
    void filterProcesses(const QString &query) {
        const QString needle = query.trimmed();
        for (int row = 0; row < processTable->rowCount(); ++row) {
            bool match = needle.isEmpty();
            for (int col = 0; col < processTable->columnCount() && !match; ++col) {
                const auto *cell = processTable->item(row, col);
                match = cell && cell->text().contains(needle, Qt::CaseInsensitive);
            }
            processTable->setRowHidden(row, !match);
        }
    }
    void refreshProcesses() {
#ifdef Q_OS_WIN
        FILETIME idle{}, kernel{}, user{};
        quint64 systemDelta = 0;
        if (GetSystemTimes(&idle, &kernel, &user)) {
            const quint64 current = fileTimeValue(kernel) + fileTimeValue(user);
            if (previousSystemCpu && current >= previousSystemCpu)
                systemDelta = current - previousSystemCpu;
            previousSystemCpu = current;
        }
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) {
            stateLabel->setText("Не вдалося отримати список процессов");
            return;
        }
        processTable->setSortingEnabled(false);
        processTable->setRowCount(0);
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        const DWORD ownPid = GetCurrentProcessId();
        if (Process32FirstW(snapshot, &entry)) {
            do {
                const DWORD pid = entry.th32ProcessID;
                const QString name = QString::fromWCharArray(entry.szExeFile);
                QString path = "Недоступен";
                QString memory = "—";
                QString cpu = "—";
                HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
                if (process) {
                    wchar_t imagePath[32768]{};
                    DWORD pathLength = static_cast<DWORD>(sizeof(imagePath) / sizeof(imagePath[0]));
                    if (QueryFullProcessImageNameW(process, 0, imagePath, &pathLength))
                        path = QString::fromWCharArray(imagePath, static_cast<int>(pathLength));
                    PROCESS_MEMORY_COUNTERS_EX counters{};
                    counters.cb = sizeof(counters);
                    if (GetProcessMemoryInfo(process, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters)))
                        memory = QString::number(counters.WorkingSetSize / (1024.0 * 1024.0), 'f', 1) + " MB";
                    FILETIME created{}, exited{}, processKernel{}, processUser{};
                    if (GetProcessTimes(process, &created, &exited, &processKernel, &processUser)) {
                        const quint64 current = fileTimeValue(processKernel) + fileTimeValue(processUser);
                        const quint64 old = previousCpu.value(pid, 0);
                        if (old && systemDelta && current >= old) {
                            SYSTEM_INFO info{};
                            GetSystemInfo(&info);
                            const double percent = (current - old) * qMax(1u, info.dwNumberOfProcessors) * 100.0 / systemDelta;
                            cpu = QString::number(percent, 'f', 1) + "%";
                        } else if (old) cpu = "0.0%";
                        previousCpu.insert(pid, current);
                    }
                    CloseHandle(process);
                }
                const int row = processTable->rowCount();
                processTable->insertRow(row);
                const QStringList values{name, QString::number(pid), cpu, memory, path};
                for (int col = 0; col < values.size(); ++col) {
                    auto *cell = new QTableWidgetItem(values[col]);
                    if (col == 1) cell->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(static_cast<qulonglong>(pid)));
                    processTable->setItem(row, col, cell);
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        processTable->setSortingEnabled(true);
        filterProcesses(processSearch->text());
        stateLabel->setText(QString("Процессов в списке: %1").arg(processTable->rowCount()));
#else
        stateLabel->setText("Диспетчер процессов доступний лише у Windows");
#endif
    }
    void endSelectedProcess() {
#ifdef Q_OS_WIN
        const int row = processTable->currentRow();
        if (row < 0 || !processTable->item(row, 1)) {
            QMessageBox::information(this, "Диспетчер задач", "Выберите процесс в списке.");
            return;
        }
        const DWORD pid = processTable->item(row, 1)->data(Qt::UserRole).toUInt();
        const QString name = processTable->item(row, 0)->text();
        const QString protectedNames[] = {
            "System", "System Idle Process", "Registry", "smss.exe", "csrss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
            "svchost.exe", "fontdrvhost.exe", "dwm.exe"
        };
        if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) {
            QMessageBox::warning(this, "Завершение процесса", "Этот системный процесс или сам Klewi нельзя завершить отсюда.");
            return;
        }
        for (const QString &protectedName : protectedNames) {
            if (name.compare(protectedName, Qt::CaseInsensitive) == 0) {
                QMessageBox::warning(this, "Завершение процесса", "Завершение этого системного процесса заблокировано.");
                return;
            }
        }
        const auto answer = QMessageBox::question(this, "Завершить процесс",
            QString("Завершить %1 (PID %2)? Несохранённые данные программы могут быть потеряны.")
                .arg(name).arg(pid),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes) return;
        HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (!process) {
            QMessageBox::warning(this, "Завершение процесса",
                "Windows не предоставила доступ. Возможно, нужны права администратора или процесс уже завершился.");
            return;
        }
        const BOOL terminated = TerminateProcess(process, 1);
        CloseHandle(process);
        if (!terminated)
            QMessageBox::warning(this, "Завершение процесса", "Windows не удалось завершить процесс.");
        else
            refreshProcesses();
#else
        QMessageBox::information(this, "Диспетчер задач", "Эта функция доступна только в Windows.");
#endif
    }

    void setupTray() {
        tray = new QSystemTrayIcon(this);
        tray->setIcon(QIcon(":/icons/klewi.ico"));
        tray->setToolTip("Klewi Antivirus");
        auto *menu = new QMenu(this);
        auto *openAction = menu->addAction("Открыть Klewi");
        connect(openAction, &QAction::triggered, this, [this] {
            showNormal(); raise(); activateWindow();
        });
        tray->setContextMenu(menu);
        connect(tray, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
                    showNormal(); raise(); activateWindow();
                }
            });
        tray->show();
    }
protected:
    void closeEvent(QCloseEvent *event) override {
        if (tray && QSystemTrayIcon::isSystemTrayAvailable() && tray->isVisible()) {
            hide();
            event->ignore();
            return;
        }
        event->ignore();
        QMessageBox::information(this, "Klewi",
            "Системный трей недоступен. Программа останется открытой.");
    }
public:
    MainWindow() {
        setWindowTitle("Klewi Антивирус");
        setWindowIcon(QIcon(":/icons/klewi.ico"));
        resize(1180, 720);
        auto *central = new QWidget(this);
        auto *layout = new QVBoxLayout(central);
        layout->setContentsMargins(16, 14, 16, 14);
        layout->setSpacing(10);

        auto *top = new QHBoxLayout();
        auto *heading = new QLabel("Klewi");
        QFont headingFont = heading->font();
        headingFont.setPointSize(18);
        headingFont.setBold(true);
        heading->setFont(headingFont);
        auto *version = new QLabel("ANTIVIRUS  /  WINDOWS");
        version->setStyleSheet("color:#87909b;font-size:10px;letter-spacing:1px;");
        top->addWidget(heading);
        top->addSpacing(8);
        top->addWidget(version);
        top->addStretch(1);
        stateLabel = new QLabel("Готово");
        top->addWidget(stateLabel);

        auto *tabs = new QTabWidget(this);
        auto *scanTab = new QWidget();
        auto *scanLayout = new QVBoxLayout(scanTab);
        scanLayout->setContentsMargins(10, 12, 10, 10);
        auto *modeRow = new QHBoxLayout();
        fileButton = new QPushButton("Проверить файл");
        folderButton = new QPushButton("Проверить папку");
        processButton = new QPushButton("Проверить процессы");
        stopButton = new QPushButton("Остановить");
        stopButton->setEnabled(false);
        connect(fileButton, &QPushButton::clicked, this, [this] { scanFile(); });
        connect(folderButton, &QPushButton::clicked, this, [this] { scanFolder(); });
        connect(processButton, &QPushButton::clicked, this, [this] { scanProcesses(); });
        connect(stopButton, &QPushButton::clicked, this, [this] { stopScan(); });
        modeRow->addWidget(fileButton);
        modeRow->addWidget(folderButton);
        modeRow->addWidget(processButton);
        modeRow->addStretch(1);
        modeRow->addWidget(stopButton);
        proExportButton = new QPushButton("Экспорт CSV · PRO");
        proExportButton->setEnabled(false);
        connect(proExportButton, &QPushButton::clicked, this, [this] { exportReportCsv(); });
        modeRow->addWidget(proExportButton);

        targetEdit = new QLineEdit();
        targetEdit->setReadOnly(true);
        targetEdit->setPlaceholderText("Вибраний шлях до файла або папки");
        summary = new QLabel("Проверка ещё не запускалась.");
        progress = new QProgressBar();
        progress->setTextVisible(false);
        progress->setFixedHeight(5);
        etaLabel = new QLabel("Примерное время будет показано во время проверки.");
        results = new QTableWidget(0, 6);
        results->setHorizontalHeaderLabels({"Статус", "Категория", "Риск", "Файл / процесс", "SHA-256", "Причина"});
        results->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
        results->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
        results->setSelectionBehavior(QAbstractItemView::SelectRows);
        results->setEditTriggers(QAbstractItemView::NoEditTriggers);
        results->setAlternatingRowColors(true);
        results->verticalHeader()->setVisible(false);
        scanLayout->addLayout(modeRow);
        scanLayout->addWidget(targetEdit);
        scanLayout->addWidget(summary);
        scanLayout->addWidget(progress);
        scanLayout->addWidget(etaLabel);
        scanLayout->addWidget(results, 1);
        tabs->addTab(scanTab, "Проверка");

        auto *processTab = new QWidget();
        auto *processLayout = new QVBoxLayout(processTab);
        auto *processToolbar = new QHBoxLayout();
        processSearch = new QLineEdit();
        processSearch->setPlaceholderText("Поиск по имени, PID или пути…");
        auto *refreshButton = new QPushButton("Обновить");
        auto *endButton = new QPushButton("Завершить процесс");
        processToolbar->addWidget(processSearch, 1);
        processToolbar->addWidget(refreshButton);
        processToolbar->addWidget(endButton);
        processTable = new QTableWidget(0, 5);
        processTable->setHorizontalHeaderLabels({"Процес", "PID", "ЦП", "Память", "Шлях до файла"});
        processTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
        processTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        processTable->setSelectionMode(QAbstractItemView::SingleSelection);
        processTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        processTable->setAlternatingRowColors(true);
        processTable->verticalHeader()->setVisible(false);
        processTable->setSortingEnabled(true);
        connect(refreshButton, &QPushButton::clicked, this, [this] { refreshProcesses(); });
        connect(endButton, &QPushButton::clicked, this, [this] { endSelectedProcess(); });
        connect(processSearch, &QLineEdit::textChanged, this, [this](const QString &text) { filterProcesses(text); });
        connect(processTable, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
            const QString path = processTable->item(row, 4)->text();
            if (QFileInfo::exists(path))
                QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(path).absolutePath()));
        });
        processLayout->addLayout(processToolbar);
        processLayout->addWidget(processTable, 1);
        auto *processNote = new QLabel("Загрузка ЦП и использование памяти обновляются автоматически. Двойной щелчок открывает папку исполняемого файла. Доступ к системным процессам ограничен Windows.");
        processNote->setWordWrap(true);
        processLayout->addWidget(processNote);
        tabs->addTab(processTab, "Диспетчер задач");

        auto *canaryTab = new QWidget();
        auto *canaryLayout = new QVBoxLayout(canaryTab);
        auto *info = new QLabel("Тестовый wallet.dat без ключей и средств. Монитор фиксирует изменение или удаление, но не обычное чтение.");
        info->setWordWrap(true);
        canaryDirectory = new QLineEdit();
        canaryDirectory->setPlaceholderText("Папка для тестового файла");
        auto *choose = new QPushButton("Обзор");
        connect(choose, &QPushButton::clicked, this, [this] {
            const QString dir = QFileDialog::getExistingDirectory(this, "Выбрать папку");
            if (!dir.isEmpty()) canaryDirectory->setText(dir);
        });
        auto *dirRow = new QHBoxLayout();
        dirRow->addWidget(canaryDirectory, 1);
        dirRow->addWidget(choose);
        auto *create = new QPushButton("Создать тестовый wallet.dat");
        connect(create, &QPushButton::clicked, this, [this] { createCanary(); });
        canaryFile = new QLineEdit();
        canaryFile->setPlaceholderText("Путь к тестовому wallet.dat");
        auto *watch = new QPushButton("Следить");
        auto *stopWatch = new QPushButton("Остановить");
        connect(watch, &QPushButton::clicked, this, [this] { startCanaryWatch(); });
        connect(stopWatch, &QPushButton::clicked, this, [this] { stopCanaryWatch(); });
        auto *watchRow = new QHBoxLayout();
        watchRow->addWidget(watch);
        watchRow->addWidget(stopWatch);
        canaryStatus = new QLabel("Монитор не запущен.");
        canaryStatus->setWordWrap(true);
        canaryLayout->addWidget(info);
        canaryLayout->addLayout(dirRow);
        canaryLayout->addWidget(create);
        canaryLayout->addWidget(canaryFile);
        canaryLayout->addLayout(watchRow);
        canaryLayout->addWidget(canaryStatus);
        canaryLayout->addStretch(1);
        tabs->addTab(canaryTab, "Canary");

        auto *licenseTab = new QWidget();
        auto *licenseLayout = new QVBoxLayout(licenseTab);
        auto *licenseTitle = new QLabel("Klewi Antivirus Pro");
        QFont licenseFont = licenseTitle->font();
        licenseFont.setPointSize(16);
        licenseFont.setBold(true);
        licenseTitle->setFont(licenseFont);
        auto *licenseInfo = new QLabel("Активируйте бессрочную лицензию Pro. Проверка ключа выполняется локально, без подключения к интернету. Pro открывает экспорт результатов проверки в CSV.");
        licenseInfo->setWordWrap(true);
        licenseEdit = new QLineEdit();
        licenseEdit->setPlaceholderText("Вставьте ключ KLEWI-PRO1…");
        auto *activateButton = new QPushButton("Активировать");
        connect(activateButton, &QPushButton::clicked, this, [this] { activatePro(); });
        licenseStatus = new QLabel("Проверка лицензии…");
        licenseStatus->setWordWrap(true);
        licenseLayout->addWidget(licenseTitle);
        licenseLayout->addWidget(licenseInfo);
        licenseLayout->addWidget(licenseEdit);
        licenseLayout->addWidget(activateButton);
        licenseLayout->addWidget(licenseStatus);
        licenseLayout->addStretch(1);
        tabs->addTab(licenseTab, "Klewi Pro");

        layout->addLayout(top);
        layout->addWidget(tabs, 1);
        setCentralWidget(central);
        processTimer = new QTimer(this);
        processTimer->setInterval(2000);
        connect(processTimer, &QTimer::timeout, this, [this] { refreshProcesses(); });
        processTimer->start();
        QTimer::singleShot(0, this, [this] { refreshProcesses(); });
        etaTimer = new QTimer(this);
        connect(etaTimer, &QTimer::timeout, this, [this] { updateEta(); });
        setupTray();
        loadProLicense();

        setStyleSheet(
            "QMainWindow,QWidget{background:#171a1f;color:#e3e6ea;}"
            "QLineEdit,QTableWidget{background:#1e232a;border:1px solid #343b45;padding:6px;}"
            "QPushButton{background:#292f38;border:1px solid #3a424d;border-radius:3px;padding:8px 12px;color:#e3e6ea;}"
            "QPushButton:hover{background:#343c47;}"
            "QPushButton:disabled{color:#707984;background:#242930;}"
            "QHeaderView::section{background:#252b33;padding:7px;border:0;color:#aeb6c0;}"
            "QTableWidget{gridline-color:#303741;alternate-background-color:#20262e;}"
            "QTabWidget::pane{border:1px solid #343b45;}"
            "QTabBar::tab{background:#222830;padding:8px 14px;margin-right:2px;}"
            "QTabBar::tab:selected{background:#343c47;}"
            "QProgressBar{background:#282e36;border:0;}"
            "QProgressBar::chunk{background:#8ca6bd;}"
        );
    }
    ~MainWindow() override { stopCanaryWatch(); }
};

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("Klewi Антивирус");
    QApplication::setWindowIcon(QIcon(":/icons/klewi.ico"));
    QApplication::setQuitOnLastWindowClosed(false);
    MainWindow window;
    window.show();
    return app.exec();
}
