/* Reverse Engineer's Hex Editor
 * Copyright (C) 2022-2026 Daniel Collins <solemnwarning@solemnwarning.net>
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 as published by
 * the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program; if not, write to the Free Software Foundation, Inc., 51
 * Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
*/

#ifndef REHEX_TESTUTIL_HPP
#define REHEX_TESTUTIL_HPP

#include <condition_variable>
#include <functional>
#include <jansson.h>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <wx/app.h>
#include <wx/frame.h>

#include "../src/ThreadPool.hpp"

#ifdef _WIN32
#define CONFIG_EOL "\r\n"
#else
#define CONFIG_EOL "\n"
#endif

/**
 * @brief Like assert(), but compiled in release builds too.
*/
#define always_assert(expr) \
	if(!(expr)) \
	{ \
		fprintf(stderr, "Assertion failed at %s:%d: %s\n", __FILE__, __LINE__, #expr); \
		abort(); \
	}

void run_wx_for(unsigned int ms);
bool run_wx_until(const std::function<bool()> &predicate, unsigned int timeout_ms = 10000, unsigned int check_interval_ms = 100);

void write_file(const std::string &filename, const std::vector<unsigned char>& data);
void write_file(const std::string &filename, const void *data, size_t size);
std::vector<unsigned char> read_file(const std::string &filename);

/**
 * @brief Obtain a reproducible sequence of psuedorandom bytes.
 *
 * @param offset  Offset into the sequence to start reading from.
 * @param length  Number of bytes to read.
*/
std::vector<unsigned char> data_pattern(size_t offset, size_t length);

class TempFilename
{
	public:
		char tmpfile[L_tmpnam];
		
		TempFilename();
		~TempFilename();
};

class TempFile: public TempFilename
{
	public:
		TempFile(const void *initial_data, size_t size);
		TempFile(const std::string &initial_data);
};

class AutoJSON
{
	public:
		json_t *json;
		
		AutoJSON();
		AutoJSON(json_t *json_obj);
		AutoJSON(const char *json_text);
		~AutoJSON();
		
		AutoJSON(const AutoJSON&) = delete;
		AutoJSON &operator=(const AutoJSON&) = delete;
		AutoJSON(AutoJSON&&) = delete;
		AutoJSON &operator=(AutoJSON&&) = delete;
		
		std::string serialise() const;
		
		bool operator==(const AutoJSON &rhs) const;
};

/**
 * @brief Smart pointer for a wxFrame.
 *
 * NOTE: Calls wxWindow::Destroy() to trigger frame destruction "soon" rather than immediately
 * destroying the owned object.
*/
class AutoFrame
{
	public:
		wxFrame *frame;
		
		AutoFrame()
		{
			frame = new wxFrame();
		}
		
		AutoFrame(wxWindow *parent, wxWindowID id, const wxString &title, const wxPoint &pos = wxDefaultPosition, const wxSize &size = wxDefaultSize, long style = wxDEFAULT_FRAME_STYLE, const wxString &name = wxFrameNameStr)
		{
			frame = new wxFrame(parent, id, title, pos, size, style, name);
		}

		AutoFrame(const AutoFrame&) = delete;
		AutoFrame &operator=(const AutoFrame&) = delete;

		AutoFrame(AutoFrame &&) = delete;
		AutoFrame &operator=(AutoFrame&&) = delete;
		
		~AutoFrame()
		{
			frame->Destroy();
			wxTheApp->ProcessIdle();
		}
		
		operator wxFrame*()
		{
			return frame;
		}
		
		wxFrame *operator->()
		{
			return frame;
		}
};

/* Used by Google Test to print out JSON data. */
std::ostream& operator<<(std::ostream& os, const AutoJSON &json);

/**
 * @brief Utility class to jam up a ThreadPool so nothing else can run.
*/
class ThreadPoolJammer
{
	public:
		ThreadPoolJammer(REHex::ThreadPool *pool);
		~ThreadPoolJammer();
		
		void yield(int count);
		
	private:
		std::mutex m_mutex;
		std::condition_variable m_cv;
		
		bool m_exit;
		int m_waiting;
		int m_yield;
		
		REHex::ThreadPool::TaskHandle m_task;
};

#endif /* !REHEX_TESTUTIL_HPP */
